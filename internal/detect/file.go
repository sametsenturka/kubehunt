package detect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	pause = 5 * time.Second
	// headBytes is how much of the start of a file recognizes it after a rename.
	headBytes = 1024
	// chunk is how much of a file one step reads.
	chunk = 4 << 20
	// longestLine is the size from which on a line is left out.
	longestLine = 8 << 20
)

// Place is how far a log file was read. The start of the file recognizes it,
// because a rotation gives it another name.
type Place struct {
	Head string `json:"head,omitempty"`
	// Size is the number of bytes in Head.
	Size   int   `json:"size,omitempty"`
	Offset int64 `json:"offset"`
}

// follower reads the log file of one cluster.
type follower struct {
	service *Service
	path    string
	cluster string
	file    *os.File
	place   Place
	// rest is the line that has no end yet, and skipping is set while a line that
	// is too long goes by.
	rest     []byte
	skipping bool
}

// Loop reads the files of the service and watches for silence until the context
// ends.
func (service *Service) Loop(ctx context.Context) {
	followers := map[string]*follower{}
	defer func() {
		for _, item := range followers {
			item.close()
		}
	}()
	problems := map[string]string{}
	ticker := time.NewTicker(pause)
	defer ticker.Stop()
	for {
		for name, path := range service.Files {
			cluster := service.Cluster(name)
			if cluster == "" {
				continue // The first scan tells which cluster it is.
			}
			if known := followers[name]; known != nil && known.cluster != cluster {
				known.close()
				followers[name] = nil
			}
			if followers[name] == nil {
				followers[name] = &follower{service: service, path: path, cluster: cluster}
			}
			problem := ""
			if err := followers[name].read(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				problem = err.Error()
				followers[name].close()
				followers[name] = nil
			}
			service.trouble(name, problem)
			if problem != problems[name] {
				if problem != "" {
					slog.Error("cannot read the audit log", "cluster", name, "error", problem)
				}
				problems[name] = problem
			}
		}
		if err := service.Listen(ctx); err != nil && ctx.Err() == nil {
			slog.Error("cannot check the audit logs", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (service *Service) trouble(name, problem string) {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.problems[name] = problem
}

// Problem says why the file of a cluster cannot be read, or nothing.
func (service *Service) Problem(name string) string {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.problems[name]
}

// Listen notes the logs that went silent. Silence does not mean that all is well.
func (service *Service) Listen(ctx context.Context) error {
	logs, err := service.Store.AuditLogs(ctx, "")
	if err != nil {
		return err
	}
	for _, item := range logs {
		if item.Silent || service.Store.Now().Sub(item.HeardAt) < Silence {
			continue
		}
		if err := service.Store.Write(ctx, func(tx *store.Tx) error {
			log, err := tx.AuditLog(item.ClusterID, item.FirstAt)
			if err != nil || log.Silent || tx.Now.Sub(log.HeardAt) < Silence {
				return err
			}
			log.Silent = true
			return errors.Join(tx.SaveAuditLog(log), tx.AddSystemEvent(store.SystemEvent{Type: "audit_log.silent", Level: "error", Subject: item.Cluster, Message: "The audit log has sent nothing for 15 minutes. KubeHunt finds no sign of an attack in this cluster until it comes back."}))
		}); err != nil {
			return err
		}
	}
	return nil
}

func (follower *follower) close() {
	if follower.file != nil {
		_ = follower.file.Close()
		follower.file = nil
	}
}

func head(file *os.File, size int) (string, int, error) {
	data := make([]byte, size)
	count, err := file.ReadAt(data, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	sum := sha256.Sum256(data[:count])
	return hex.EncodeToString(sum[:16]), count, nil
}

// is reports whether a file starts like the one that was read last.
func (place Place) is(file *os.File) bool {
	if place.Size == 0 {
		return false
	}
	found, count, err := head(file, place.Size)
	return err == nil && count == place.Size && found == place.Head
}

// older lists the renamed files of a rotation, the newest first. Compressed
// ones cannot be continued.
func (follower *follower) older() ([]string, error) {
	directory, name := filepath.Split(follower.path)
	entries, err := os.ReadDir(filepath.Clean(cmp.Or(directory, ".")))
	if err != nil {
		return nil, err
	}
	extension := filepath.Ext(name)
	stem := strings.TrimSuffix(name, extension)
	type file struct {
		path string
		at   time.Time
	}
	var files []file
	for _, entry := range entries {
		other := entry.Name()
		if other == name || !entry.Type().IsRegular() || !strings.HasPrefix(other, stem) || strings.HasSuffix(other, ".gz") {
			continue
		}
		if info, err := entry.Info(); err == nil {
			files = append(files, file{filepath.Join(directory, other), info.ModTime()})
		}
	}
	slices.SortFunc(files, func(left, right file) int { return right.at.Compare(left.at) })
	paths := make([]string, len(files))
	for index, item := range files {
		paths[index] = item.path
	}
	return paths, nil
}

// start finds the place where the last run stopped. If the file was rotated
// since then, the rest of the old one comes first, and then every newer one.
func (follower *follower) start(ctx context.Context) error {
	logs, err := follower.service.Store.AuditLogs(ctx, follower.cluster)
	if err != nil {
		return err
	}
	var known Place
	if len(logs) > 0 {
		if err := json.Unmarshal(logs[0].Place, &known); err != nil {
			return err
		}
	}
	file, err := os.Open(follower.path)
	if err != nil {
		return err
	}
	if known.Size > 0 && !known.is(file) {
		paths, err := follower.older()
		if err != nil {
			_ = file.Close()
			return err
		}
		var later []string
		for _, path := range paths {
			old, err := os.Open(path)
			if err != nil {
				continue
			}
			if !known.is(old) {
				_ = old.Close()
				later = append(later, path)
				continue
			}
			follower.use(old, known)
			if err := follower.drain(ctx); err != nil {
				_ = file.Close()
				return err
			}
			for _, path := range slices.Backward(later) {
				if err := follower.next(ctx, path); err != nil {
					_ = file.Close()
					return err
				}
			}
			break
		}
		known = Place{}
	}
	follower.use(file, known)
	return nil
}

func (follower *follower) use(file *os.File, place Place) {
	follower.close()
	follower.file, follower.place, follower.rest, follower.skipping = file, place, nil, false
}

func (follower *follower) next(ctx context.Context, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	follower.use(file, Place{})
	return follower.drain(ctx)
}

// read judges what the file got since the last time.
func (follower *follower) read(ctx context.Context) error {
	if follower.file == nil {
		if err := follower.start(ctx); err != nil {
			return err
		}
	}
	// The name is looked up before the rest is read. If it leads to a new file by
	// then, nobody writes into the old one any more.
	now, err := os.Stat(follower.path)
	if errors.Is(err, fs.ErrNotExist) {
		return follower.drain(ctx) // Between the two steps of a rotation.
	} else if err != nil {
		return err
	}
	open, err := follower.file.Stat()
	if err != nil {
		return err
	}
	if os.SameFile(now, open) {
		if open.Size() < follower.place.Offset || follower.place.Size > 0 && !follower.place.is(follower.file) { // Somebody emptied it.
			follower.place, follower.rest, follower.skipping = Place{}, nil, false
		}
		return follower.drain(ctx)
	}
	if err := follower.drain(ctx); err != nil {
		return err
	}
	// More than one rotation may have happened, so the files in between come first.
	follower.close()
	if err := follower.start(ctx); err != nil {
		return err
	}
	return follower.drain(ctx)
}

// drain reads up to the current end of the file.
func (follower *follower) drain(ctx context.Context) error {
	buffer := make([]byte, chunk)
	for {
		if follower.place.Size < headBytes {
			var err error
			if follower.place.Head, follower.place.Size, err = head(follower.file, headBytes); err != nil {
				return err
			}
		}
		// The unfinished line stays in memory, so the file is read behind it.
		count, err := follower.file.ReadAt(buffer, follower.place.Offset+int64(len(follower.rest)))
		if count == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := follower.judge(ctx, append(follower.rest, buffer[:count]...)); err != nil {
			return err
		}
	}
}

// judge handles the complete lines in some bytes, and keeps the rest.
func (follower *follower) judge(ctx context.Context, data []byte) error {
	end := bytes.LastIndexByte(data, '\n') + 1
	var batch Batch
	rest := bytes.Clone(data[end:])
	place := follower.place
	place.Offset += int64(end)
	if len(rest) > longestLine {
		if !follower.skipping {
			batch.Broken++
		}
		place.Offset += int64(len(rest))
		rest = nil
	}
	lines := data[:end]
	if follower.skipping && end > 0 {
		lines = lines[bytes.IndexByte(lines, '\n')+1:]
	}
	for line := range bytes.Lines(lines) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			batch.add(line)
		}
	}
	skipping := len(rest) == 0 && len(data)-end > longestLine || follower.skipping && end == 0
	if end > 0 || place.Offset != follower.place.Offset {
		if _, err := follower.service.judge(ctx, follower.cluster, batch, &place); err != nil {
			return fmt.Errorf("judge the events: %w", err)
		}
	}
	follower.place, follower.rest, follower.skipping = place, rest, skipping
	return nil
}
