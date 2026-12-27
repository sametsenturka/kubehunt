// Package vulndb keeps a local copy of public vulnerability data. Package
// lists are matched locally and never leave the machine.
package vulndb

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	formatVersion    = 2
	refreshAfter     = 24 * time.Hour
	staleAfter       = 7 * 24 * time.Hour
	maxDownloadBytes = 2 << 30

	defaultOSVURL  = "https://storage.googleapis.com/osv-vulnerabilities"
	defaultKEVURL  = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
	defaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Ecosystems lists the supported OSV ecosystems.
var Ecosystems = []string{"Alpine", "Debian", "Go", "PyPI", "npm"}

// Database is a directory of cached advisory indexes.
type Database struct {
	Dir     string
	Offline bool
	Client  *http.Client
	Now     func() time.Time
	// Progress receives one line per download when set.
	Progress func(string)

	OSVURL, KEVURL, EPSSURL string

	indexes  map[string]*Index
	kev      map[string]struct{}
	epss     map[string]float64
	status   domain.VulnerabilityDatabase
	enriched bool
}

// New uses the directory, or the user cache directory when it is empty.
func New(dir string) (*Database, error) {
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("find vulnerability database directory: %w", err)
		}
		dir = filepath.Join(cache, "kubehunt", "vulndb")
	}
	return &Database{Dir: dir}, nil
}

type stored struct {
	Format    int
	UpdatedAt time.Time
	Index     *Index
	KEV       []string
	EPSS      map[string]float64
	// Published is the day of the source, which is not the day of the download.
	Published string
}

func (database *Database) now() time.Time {
	if database.Now != nil {
		return database.Now()
	}
	return time.Now()
}

func (database *Database) client() *http.Client {
	if database.Client != nil {
		return database.Client
	}
	return &http.Client{Timeout: 15 * time.Minute}
}

func (database *Database) progress(format string, values ...any) {
	if database.Progress != nil {
		database.Progress(fmt.Sprintf(format, values...))
	}
}

// Load makes the ecosystems and the exploitation data available, refreshing
// files older than a day unless the database is offline.
func (database *Database) Load(ctx context.Context, ecosystems []string) error {
	return database.load(ctx, ecosystems, false)
}

// Downloaded returns the ecosystems with local data.
func (database *Database) Downloaded() []string {
	return slices.DeleteFunc(slices.Clone(Ecosystems), func(ecosystem string) bool {
		_, err := os.Stat(filepath.Join(database.Dir, "osv-"+ecosystem+".gob.gz"))
		return err != nil
	})
}

// Update downloads everything again.
func (database *Database) Update(ctx context.Context, ecosystems []string) error {
	if database.Offline {
		return errors.New("cannot update the vulnerability database in offline mode")
	}
	return database.load(ctx, ecosystems, true)
}

func (database *Database) load(ctx context.Context, ecosystems []string, force bool) error {
	if database.indexes == nil {
		database.indexes = map[string]*Index{}
		database.status.Source = "OSV"
	}
	if err := os.MkdirAll(database.Dir, 0o755); err != nil {
		return fmt.Errorf("create vulnerability database directory: %w", err)
	}
	for _, ecosystem := range ecosystems {
		if database.indexes[ecosystem] != nil && !force {
			continue
		}
		data, err := database.fetch(ctx, "osv-"+ecosystem, ecosystem+" advisories", force, func(target *stored) error {
			address, err := url.JoinPath(first(database.OSVURL, defaultOSVURL), ecosystem, "all.zip")
			if err != nil {
				return err
			}
			archive, err := database.download(ctx, address)
			if err != nil {
				return err
			}
			defer os.Remove(archive)
			target.Index, err = buildIndex(ecosystem, archive)
			return err
		})
		if err != nil {
			return err
		}
		if data.Index == nil {
			return fmt.Errorf("the cached %s advisories are damaged; run kubehunt db update", ecosystem)
		}
		database.indexes[ecosystem] = data.Index
		database.status.Ecosystems = append(database.status.Ecosystems, ecosystem)
		if database.status.UpdatedAt.IsZero() || data.UpdatedAt.Before(database.status.UpdatedAt) {
			database.status.UpdatedAt = data.UpdatedAt
		}
	}
	if !database.enriched || force {
		database.enrich(ctx, force)
	}
	sort.Strings(database.status.Ecosystems)
	database.status.Stale = !database.status.UpdatedAt.IsZero() && database.now().Sub(database.status.UpdatedAt) > staleAfter
	return nil
}

// enrich loads KEV and EPSS. Either can be missing without failing the scan,
// but the report then says so.
func (database *Database) enrich(ctx context.Context, force bool) {
	database.enriched = true
	kev, err := database.fetch(ctx, "kev", "CISA KEV", force, func(target *stored) error {
		return database.stream(ctx, first(database.KEVURL, defaultKEVURL), func(reader io.Reader) error {
			var catalog struct {
				Released        time.Time `json:"dateReleased"`
				Vulnerabilities []struct {
					ID string `json:"cveID"`
				} `json:"vulnerabilities"`
			}
			if err := json.NewDecoder(reader).Decode(&catalog); err != nil {
				return fmt.Errorf("decode KEV catalog: %w", err)
			}
			for _, item := range catalog.Vulnerabilities {
				target.KEV = append(target.KEV, item.ID)
			}
			target.Published = date(catalog.Released, target.UpdatedAt)
			if len(target.KEV) == 0 {
				return errors.New("KEV catalog is empty")
			}
			return nil
		})
	})
	if err == nil {
		database.kev = make(map[string]struct{}, len(kev.KEV))
		for _, id := range kev.KEV {
			database.kev[id] = struct{}{}
		}
		database.status.KEV, database.status.KEVDate = true, cmp.Or(kev.Published, date(time.Time{}, kev.UpdatedAt))
	} else {
		database.warn("Known exploited vulnerability data is unavailable, so exploited CVEs are not marked: " + err.Error())
	}
	epss, err := database.fetch(ctx, "epss", "EPSS scores", force, func(target *stored) error {
		return database.stream(ctx, first(database.EPSSURL, defaultEPSSURL), func(reader io.Reader) error {
			var err error
			var scored time.Time
			target.EPSS, scored, err = readEPSS(reader)
			target.Published = date(scored, target.UpdatedAt)
			return err
		})
	})
	if err == nil {
		database.epss = epss.EPSS
		database.status.EPSS, database.status.EPSSDate = true, cmp.Or(epss.Published, date(time.Time{}, epss.UpdatedAt))
	} else {
		database.warn("EPSS data is unavailable, so exploitation probability is not shown: " + err.Error())
	}
}

func (database *Database) warn(message string) {
	for _, existing := range database.status.Warnings {
		if existing == message {
			return
		}
	}
	database.status.Warnings = append(database.status.Warnings, message)
}

// Status describes the loaded data.
func (database *Database) Status() domain.VulnerabilityDatabase { return database.status }

func (database *Database) fetch(_ context.Context, name, label string, force bool, refresh func(*stored) error) (stored, error) {
	file := filepath.Join(database.Dir, name+".gob.gz")
	cached, cacheErr := readStored(file)
	if cacheErr == nil && !force && (database.Offline || database.now().Sub(cached.UpdatedAt) < refreshAfter) {
		return cached, nil
	}
	if database.Offline {
		return stored{}, fmt.Errorf("%s are not in the offline database at %s", label, database.Dir)
	}
	database.progress("Downloading %s", label)
	fresh := stored{Format: formatVersion, UpdatedAt: database.now().UTC()}
	if err := refresh(&fresh); err != nil {
		if cacheErr == nil && !force {
			database.warn(fmt.Sprintf("%s could not be refreshed, so data from %s is used: %v", label, cached.UpdatedAt.Format(time.DateOnly), err))
			return cached, nil
		}
		return stored{}, fmt.Errorf("download %s: %w", label, err)
	}
	if err := writeStored(file, fresh); err != nil {
		return stored{}, err
	}
	return fresh, nil
}

func (database *Database) stream(ctx context.Context, address string, consume func(io.Reader) error) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "kubehunt")
	response, err := database.client().Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %s", response.Status)
	}
	return consume(io.LimitReader(response.Body, maxDownloadBytes))
}

func (database *Database) download(ctx context.Context, address string) (string, error) {
	file, err := os.CreateTemp(database.Dir, "download-*.zip")
	if err != nil {
		return "", fmt.Errorf("create download file: %w", err)
	}
	err = database.stream(ctx, address, func(reader io.Reader) error {
		_, err := io.Copy(file, reader)
		return err
	})
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

func readStored(path string) (stored, error) {
	file, err := os.Open(path)
	if err != nil {
		return stored{}, err
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return stored{}, err
	}
	var result stored
	if err := gob.NewDecoder(reader).Decode(&result); err != nil {
		return stored{}, err
	}
	if result.Format != formatVersion {
		return stored{}, errors.New("unsupported database format")
	}
	return result, nil
}

// writeStored replaces the file atomically so an interrupted update keeps the
// previous data usable.
func writeStored(path string, value stored) (err error) {
	file, err := os.CreateTemp(filepath.Dir(path), "write-*")
	if err != nil {
		return fmt.Errorf("write vulnerability database: %w", err)
	}
	defer func() {
		if err != nil {
			os.Remove(file.Name())
			err = fmt.Errorf("write vulnerability database: %w", err)
		}
	}()
	writer, _ := gzip.NewWriterLevel(file, gzip.BestSpeed)
	err = gob.NewEncoder(writer).Encode(value)
	if closeErr := writer.Close(); err == nil {
		err = closeErr
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// date uses the day of the download if the source does not name its own.
func date(published, downloaded time.Time) string {
	if published.IsZero() {
		published = downloaded
	}
	return published.UTC().Format(time.DateOnly)
}

var scoreDate = regexp.MustCompile(`score_date:(\d{4}-\d{2}-\d{2})`)

func readEPSS(reader io.Reader) (map[string]float64, time.Time, error) {
	var scored time.Time
	decompressed, err := gzip.NewReader(reader)
	if err != nil {
		return nil, scored, fmt.Errorf("decode EPSS scores: %w", err)
	}
	// The first line is a comment with the model and the day of the scores.
	content := bufio.NewReader(decompressed)
	if start, _ := content.Peek(200); len(start) > 0 && start[0] == '#' {
		if match := scoreDate.FindSubmatch(start); match != nil {
			scored, _ = time.Parse(time.DateOnly, string(match[1]))
		}
	}
	rows := csv.NewReader(content)
	rows.Comment = '#'
	rows.FieldsPerRecord = -1
	rows.ReuseRecord = true
	result := map[string]float64{}
	for {
		row, err := rows.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, scored, fmt.Errorf("decode EPSS scores: %w", err)
		}
		if len(row) < 2 || !strings.HasPrefix(row[0], "CVE-") {
			continue
		}
		if value, err := strconv.ParseFloat(row[1], 64); err == nil {
			result[strings.Clone(row[0])] = value
		}
	}
	if len(result) == 0 {
		return nil, scored, errors.New("EPSS scores are empty")
	}
	return result, scored, nil
}

func first(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
