package vulndb

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"

	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const maxRecordBytes = 32 << 20

type osvRecord struct {
	ID        string    `json:"id"`
	Withdrawn string    `json:"withdrawn"`
	Aliases   []string  `json:"aliases"`
	Upstream  []string  `json:"upstream"`
	Summary   string    `json:"summary"`
	Details   string    `json:"details"`
	Severity  []osvCVSS `json:"severity"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Severity []osvCVSS `json:"severity"`
		Ranges   []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Versions  []string `json:"versions"`
		Ecosystem struct {
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	Database struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
}

type osvCVSS struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Advisory is the part of an OSV record that a report needs.
type Advisory struct {
	ID       string
	Aliases  []string
	Summary  string
	CVSS     float64
	Vector   string
	Severity domain.Severity
}

// Affected is one affected package range set.
type Affected struct {
	Advisory  int
	Release   string
	Intervals []Interval
	Versions  []string
	// Unimportant marks issues Debian does not treat as security relevant.
	Unimportant bool
}

// Interval is a half-open affected range. LastAffected closes it inclusively.
type Interval struct {
	Introduced   string
	Fixed        string
	LastAffected string
}

// Index is the compact form of one ecosystem's advisories.
type Index struct {
	Ecosystem  string
	Advisories []Advisory
	Packages   map[string][]Affected
	// Releases lists the distribution releases with advisories. The value is
	// false when only fixed issues are known, which is the case for Debian
	// releases that the security tracker no longer covers.
	Releases map[string]bool
}

func buildIndex(ecosystem, archivePath string) (*Index, error) {
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, fmt.Errorf("open advisory archive: %w", err)
	}
	defer archive.Close()

	records := make([]*osvRecord, len(archive.File))
	jobs := make(chan int)
	var wait sync.WaitGroup
	var failure error
	var once sync.Once
	for range max(1, runtime.GOMAXPROCS(0)) {
		wait.Go(func() {
			for index := range jobs {
				record, err := readRecord(archive.File[index])
				if err != nil {
					once.Do(func() { failure = err })
					continue
				}
				records[index] = record
			}
		})
	}
	for index := range archive.File {
		jobs <- index
	}
	close(jobs)
	wait.Wait()
	if failure != nil {
		return nil, failure
	}

	result := &Index{Ecosystem: ecosystem, Packages: map[string][]Affected{}, Releases: map[string]bool{}}
	for _, record := range records {
		if record != nil && !record.isDebianNotice() {
			result.add(ecosystem, record)
		}
	}
	byCVE := map[string]int{}
	for number, item := range result.Advisories {
		for _, alias := range item.Aliases {
			byCVE[alias] = number
		}
	}
	for _, record := range records {
		if record != nil && record.isDebianNotice() {
			result.addNotice(ecosystem, record, byCVE)
		}
	}
	if len(result.Advisories) == 0 {
		return nil, fmt.Errorf("advisory archive for %s has no usable records", ecosystem)
	}
	return result, nil
}

func readRecord(file *zip.File) (*osvRecord, error) {
	if !strings.HasSuffix(file.Name, ".json") {
		return nil, nil
	}
	reader, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("read advisory %s: %w", file.Name, err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, maxRecordBytes))
	if err != nil {
		return nil, fmt.Errorf("read advisory %s: %w", file.Name, err)
	}
	var record osvRecord
	if err := json.Unmarshal(content, &record); err != nil {
		return nil, fmt.Errorf("decode advisory %s: %w", file.Name, err)
	}
	if record.Withdrawn != "" {
		return nil, nil
	}
	return &record, nil
}

func (record *osvRecord) isDebianNotice() bool {
	return strings.HasPrefix(record.ID, "DSA-") || strings.HasPrefix(record.ID, "DLA-") || strings.HasPrefix(record.ID, "DTSA-")
}

// addNotice uses DSA and DLA notices for releases without CVE records. For
// other releases the CVE records already carry the same fixed versions.
func (index *Index) addNotice(ecosystem string, record *osvRecord, byCVE map[string]int) {
	for _, affected := range record.Affected {
		base, release, _ := strings.Cut(affected.Package.Ecosystem, ":")
		if base != ecosystem || affected.Package.Name == "" || index.Releases[release] {
			continue
		}
		entry := Affected{Release: release}
		for _, item := range affected.Ranges {
			entry.Intervals = append(entry.Intervals, intervals(item.Events)...)
		}
		if len(entry.Intervals) == 0 {
			continue
		}
		index.Releases[release] = false
		for _, id := range record.Upstream {
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			number, known := byCVE[id]
			if !known {
				number = len(index.Advisories)
				byCVE[id] = number
				index.Advisories = append(index.Advisories, Advisory{ID: id, Summary: summarize(record), Severity: domain.SeverityUnknown})
			}
			entry.Advisory = number
			index.Packages[affected.Package.Name] = append(index.Packages[affected.Package.Name], entry)
		}
	}
}

func (index *Index) add(ecosystem string, record *osvRecord) {
	number := -1
	for _, affected := range record.Affected {
		base, release, _ := strings.Cut(affected.Package.Ecosystem, ":")
		if base != ecosystem || affected.Package.Name == "" {
			continue
		}
		entry := Affected{Release: release, Unimportant: affected.Ecosystem.Urgency == "unimportant"}
		for _, item := range affected.Ranges {
			if item.Type != "GIT" {
				entry.Intervals = append(entry.Intervals, intervals(item.Events)...)
			}
		}
		if len(entry.Intervals) == 0 {
			entry.Versions = affected.Versions
		}
		if len(entry.Intervals) == 0 && len(entry.Versions) == 0 {
			continue
		}
		if number < 0 {
			number = len(index.Advisories)
			severity := record.Severity
			if len(severity) == 0 {
				severity = affected.Severity
			}
			index.Advisories = append(index.Advisories, advisory(record, severity))
		}
		entry.Advisory = number
		if release != "" {
			index.Releases[release] = true
		}
		index.Packages[affected.Package.Name] = append(index.Packages[affected.Package.Name], entry)
	}
}

func intervals(events []map[string]string) []Interval {
	var result []Interval
	open := false
	for _, event := range events {
		if value, found := event["introduced"]; found {
			result = append(result, Interval{Introduced: value})
			open = true
		}
		if !open {
			continue
		}
		if value, found := event["fixed"]; found {
			result[len(result)-1].Fixed = value
			open = false
		} else if value, found := event["last_affected"]; found {
			result[len(result)-1].LastAffected = value
			open = false
		}
	}
	return result
}

func advisory(record *osvRecord, scores []osvCVSS) Advisory {
	aliases := map[string]struct{}{}
	for _, alias := range append(append([]string(nil), record.Aliases...), record.Upstream...) {
		aliases[alias] = struct{}{}
	}
	delete(aliases, record.ID)
	result := Advisory{ID: record.ID, Summary: summarize(record)}
	for alias := range aliases {
		result.Aliases = append(result.Aliases, alias)
	}
	sort.Strings(result.Aliases)
	result.CVSS, result.Vector = score(scores)
	switch {
	case result.Vector != "":
		result.Severity = FromCVSS(result.CVSS)
	case strings.HasPrefix(record.ID, "MAL-"):
		result.Severity = domain.SeverityCritical
	default:
		label, _ := record.Database.Severity.(string)
		result.Severity = fromLabel(label)
	}
	return result
}

func summarize(record *osvRecord) string {
	text := record.Summary
	if text == "" {
		text = record.Details
	}
	text = strings.Join(strings.Fields(text), " ")
	const limit = 240
	if runes := []rune(text); len(runes) > limit {
		text = strings.TrimSpace(string(runes[:limit])) + "…"
	}
	return text
}

// score prefers CVSS v4, then v3.1 and v3.0.
func score(values []osvCVSS) (float64, string) {
	var best float64
	var vector string
	rank := -1
	for _, value := range values {
		var candidate float64
		var order int
		switch {
		case strings.HasPrefix(value.Score, "CVSS:4.0"):
			parsed, err := gocvss40.ParseVector(value.Score)
			if err != nil {
				continue
			}
			candidate, order = parsed.Score(), 2
		case strings.HasPrefix(value.Score, "CVSS:3.1"):
			parsed, err := gocvss31.ParseVector(value.Score)
			if err != nil {
				continue
			}
			candidate, order = parsed.BaseScore(), 1
		case strings.HasPrefix(value.Score, "CVSS:3.0"):
			parsed, err := gocvss30.ParseVector(value.Score)
			if err != nil {
				continue
			}
			candidate, order = parsed.BaseScore(), 0
		default:
			continue
		}
		if order > rank || (order == rank && candidate > best) {
			best, vector, rank = candidate, value.Score, order
		}
	}
	return best, vector
}

// FromCVSS applies the qualitative scale in the CVSS specification.
func FromCVSS(value float64) domain.Severity {
	switch {
	case value >= 9:
		return domain.SeverityCritical
	case value >= 7:
		return domain.SeverityHigh
	case value >= 4:
		return domain.SeverityMedium
	case value > 0:
		return domain.SeverityLow
	default:
		return domain.SeverityInfo
	}
}

func fromLabel(label string) domain.Severity {
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return domain.SeverityCritical
	case "HIGH":
		return domain.SeverityHigh
	case "MODERATE", "MEDIUM":
		return domain.SeverityMedium
	case "LOW":
		return domain.SeverityLow
	default:
		return domain.SeverityUnknown
	}
}
