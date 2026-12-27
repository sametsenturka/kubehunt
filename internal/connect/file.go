package connect

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const (
	// largestFile and keptFiles limit the disk that a file connection uses.
	largestFile = 100 << 20
	keptFiles   = 5
)

// append adds one line for each event to a file of the export directory. A full
// file gets a number, and the oldest one is deleted.
func (service *Service) append(name string, events [][]byte) (err error) {
	if service.Exports == "" {
		return errors.New("the operator of KubeHunt has not allowed files. Start KubeHunt with --export-dir")
	}
	service.files.Lock()
	defer service.files.Unlock()
	root, err := os.OpenRoot(service.Exports)
	if err != nil {
		return fmt.Errorf("cannot open the export directory: %w", err)
	}
	defer root.Close()
	data := append(bytes.Join(events, []byte("\n")), '\n')
	limit := int64(largestFile)
	if service.largest > 0 {
		limit = service.largest
	}
	info, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("cannot write the file: %w", err)
	case !info.Mode().IsRegular():
		return errors.New("the name belongs to something that is not a file")
	case info.Size() > 0 && info.Size()+int64(len(data)) > limit:
		if err := rotate(root, name); err != nil {
			return fmt.Errorf("cannot start a new file: %w", err)
		}
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("cannot write the file: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err = file.Stat()
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if err != nil {
		// A half line would break the next one.
		return errors.Join(fmt.Errorf("cannot write the file: %w", err), file.Truncate(info.Size()))
	}
	return nil
}

func rotate(root *os.Root, name string) error {
	older := func(number int) string { return fmt.Sprintf("%s.%d", name, number) }
	if err := root.Remove(older(keptFiles)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for number := keptFiles - 1; number >= 1; number-- {
		if err := root.Rename(older(number), older(number+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return root.Rename(name, older(1))
}
