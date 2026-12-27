package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const printTime = time.Minute

// printer makes PDF files with a Chromium browser that the administrator chose.
type printer struct {
	path string
	// One browser at a time keeps the memory of the console in bounds.
	busy sync.Mutex
}

func newPrinter(path string) (*printer, error) {
	found, err := exec.LookPath(path)
	if err != nil {
		return nil, fmt.Errorf("find the browser for PDF files: %w", err)
	}
	if found, err = filepath.Abs(found); err != nil {
		return nil, err
	}
	return &printer{path: found}, nil
}

// document prints a report. The browser gets an empty profile and no network.
func (printer *printer) document(ctx context.Context, console *console, report *document) ([]byte, error) {
	printer.busy.Lock()
	defer printer.busy.Unlock()
	directory, err := os.MkdirTemp("", "kubehunt-print-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := os.RemoveAll(directory); err != nil {
			slog.Warn("cannot remove a temporary directory", "error", err)
		}
	}()
	var page bytes.Buffer
	if err := console.template.ExecuteTemplate(&page, "report", report); err != nil {
		return nil, err
	}
	source, target := filepath.Join(directory, "report.html"), filepath.Join(directory, "report.pdf")
	if err := os.WriteFile(source, page.Bytes(), 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, printTime)
	defer cancel()
	address := filepath.ToSlash(source)
	if !strings.HasPrefix(address, "/") {
		address = "/" + address
	}
	command := exec.CommandContext(ctx, printer.path,
		"--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking", "--disable-component-update",
		"--host-resolver-rules=MAP * ~NOTFOUND", "--proxy-server=127.0.0.1:9", "--user-data-dir="+filepath.Join(directory, "profile"),
		"--no-pdf-header-footer", "--print-to-pdf="+target, (&url.URL{Scheme: "file", Path: address}).String())
	command.Dir = directory
	// The browser learns nothing from the environment of KubeHunt.
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + directory, "TMPDIR=" + directory, "TEMP=" + directory, "TMP=" + directory}
	command.WaitDelay = 5 * time.Second
	var output bytes.Buffer
	command.Stderr = &output
	err = command.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("print a report: %w", ctx.Err())
	}
	data, readErr := os.ReadFile(target)
	if readErr != nil || !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, fmt.Errorf("the browser made no PDF: %w: %s", errors.Join(err, readErr), clipText(strings.TrimSpace(output.String()), 500))
	}
	return data, nil
}
