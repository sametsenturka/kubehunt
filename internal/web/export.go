package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/report/machine"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/version"
)

const (
	exportLimit = 100000
	exportPage  = 2000
	// exportTime replaces the shorter limit of a page.
	exportTime = 2 * time.Minute

	formatHTML  = "html"
	formatPDF   = "pdf"
	formatCSV   = "csv"
	formatJSON  = "json"
	formatSARIF = "sarif"
)

var contentTypes = map[string]string{
	formatHTML: "text/html; charset=utf-8", formatPDF: "application/pdf", formatCSV: "text/csv; charset=utf-8", formatJSON: "application/json", formatSARIF: "application/sarif+json",
}

// amount is how many of all matching findings an export holds.
type amount struct{ Rows, Total int }

// note says that a file is not complete. It is empty for a complete file.
func (amount amount) note() string {
	if amount.Rows >= amount.Total {
		return ""
	}
	return fmt.Sprintf("Only the first %s of %s findings are in this file. Narrow the filter to get the others.", chart.Exact(float64(amount.Rows)), chart.Exact(float64(amount.Total)))
}

// each reads the matching findings page by page, up to a limit, so that a large
// list never is in memory as a whole.
func (explorer explorer) each(page store.Page, most int, visitor func(store.Finding) error) error {
	for count := 0; count < most; {
		page.Limit = min(exportPage, most-count)
		items, next, err := explorer.database.Findings(explorer.ctx(), explorer.selection(), page)
		if err != nil {
			return err
		}
		for _, item := range items {
			if err := visitor(item); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		count, page.After = count+len(items), next
	}
	return nil
}

func (explorer explorer) order() store.Page {
	return store.Page{Sort: explorer.address.Get("sort"), Ascending: explorer.address.Get("dir") == "up"}
}

// count returns how much of the list fits into a file.
func (explorer explorer) count(most int) (amount, error) {
	total, err := explorer.database.CountFindings(explorer.ctx(), explorer.selection())
	return amount{min(total, most), total}, err
}

// write writes the listed findings for other programs.
func (explorer explorer) write(output io.Writer, format string) (amount, error) {
	switch format {
	case formatJSON:
		return explorer.writeJSON(output)
	case formatSARIF:
		return explorer.writeSARIF(output)
	}
	return explorer.writeCSV(output)
}

func (explorer explorer) writeCSV(output io.Writer) (amount, error) {
	count, err := explorer.count(exportLimit)
	if err != nil {
		return count, err
	}
	writer := csv.NewWriter(output)
	header := []string{"id", "rule"}
	for _, column := range findingColumns {
		header = append(header, column.name)
	}
	if err := writer.Write(header); err != nil {
		return count, err
	}
	if err := explorer.each(explorer.order(), exportLimit, func(item store.Finding) error {
		row := []string{item.ID, dashboard.Plain(item.Rule)}
		for _, column := range findingColumns {
			if column.at != nil {
				row = append(row, column.at(item).UTC().Format(time.RFC3339))
			} else {
				row = append(row, dashboard.Plain(column.text(item)))
			}
		}
		return writer.Write(row)
	}); err != nil {
		return count, err
	}
	if note := count.note(); note != "" {
		if err := writer.Write([]string{note}); err != nil {
			return count, err
		}
	}
	writer.Flush()
	return count, writer.Error()
}

// exportedFinding is a finding with the complete result of its scanner.
type exportedFinding struct {
	store.Finding
	Details any `json:"details,omitempty"`
}

func (visit *visit) complete(item store.Finding) (exportedFinding, error) {
	detail := findingDetail{Finding: item}
	if err := detail.decode(visit.access()); err != nil {
		return exportedFinding{}, err
	}
	result := exportedFinding{Finding: item}
	result.Payload = nil
	// The details were limited to what the person can see.
	switch {
	case detail.Posture != nil:
		result.Details = detail.Posture
	case detail.Vulnerability != nil:
		result.Details = detail.Vulnerability
	case detail.Code != nil:
		result.Details = detail.Code
	}
	return result, nil
}

// writeJSON writes one finding per line inside one document.
func (explorer explorer) writeJSON(output io.Writer) (amount, error) {
	count, err := explorer.count(exportLimit)
	if err != nil {
		return count, err
	}
	scans, err := explorer.lastScans()
	if err != nil {
		return count, err
	}
	type scanned struct {
		Name    string    `json:"name"`
		EndedAt time.Time `json:"scan_ended_at"`
	}
	clusters := []scanned{}
	for _, scan := range scans {
		clusters = append(clusters, scanned{scan.Cluster, scan.EndedAt})
	}
	head, err := json.Marshal(struct {
		Schema    string    `json:"schema"`
		Tool      string    `json:"tool"`
		Version   string    `json:"version"`
		CreatedAt time.Time `json:"created_at"`
		Query     string    `json:"query"`
		Clusters  any       `json:"clusters"`
		Rows      int       `json:"rows"`
		Total     int       `json:"total"`
		Note      string    `json:"note,omitempty"`
	}{"kubehunt.findings/1", "kubehunt", version.Version, explorer.now.UTC(), explorer.query.String(), clusters, count.Rows, count.Total, count.note()})
	if err != nil {
		return count, err
	}
	if _, err := fmt.Fprintf(output, "%s,\"findings\": [", head[:len(head)-1]); err != nil {
		return count, err
	}
	encoder := json.NewEncoder(output)
	encoder.SetEscapeHTML(false)
	between := "\n"
	page := explorer.order()
	page.Details = true
	if err := explorer.each(page, exportLimit, func(item store.Finding) error {
		complete, err := explorer.complete(item)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(output, between); err != nil {
			return err
		}
		between = ","
		return encoder.Encode(complete)
	}); err != nil {
		return count, err
	}
	_, err = io.WriteString(output, "]}\n")
	return count, err
}

// writeSARIF keeps the results in memory, because the format needs all rules
// first. Its consumers accept only a part of the usual limit.
func (explorer explorer) writeSARIF(output io.Writer) (amount, error) {
	count, err := explorer.count(machine.MaxResults)
	if err != nil {
		return count, err
	}
	scans, err := explorer.lastScans()
	if err != nil {
		return count, err
	}
	gaps, err := explorer.gaps(explorer.ctx(), scans)
	if err != nil {
		return count, err
	}
	var log machine.SARIF
	for _, gap := range gaps {
		log.Notices = append(log.Notices, gap.Cluster+": "+gap.Area+" was not assessed. "+gap.Reason)
	}
	if note := count.note(); note != "" {
		log.Notices = append(log.Notices, note+" The file starts with the most severe ones.")
	}
	result := domain.ScanResult{Images: &domain.ImageScan{}, Code: &domain.CodeScan{}}
	if err := explorer.each(store.Page{Sort: "severity", Details: true}, machine.MaxResults, func(item store.Finding) error {
		detail := findingDetail{Finding: item}
		if err := detail.decode(explorer.access()); err != nil {
			return err
		}
		switch {
		case detail.Posture != nil:
			result.Findings = append(result.Findings, *detail.Posture)
		case detail.Vulnerability != nil:
			result.Images.Images = append(result.Images.Images, domain.ImageReport{Reference: detail.Vulnerability.Image, Vulnerabilities: []domain.Vulnerability{detail.Vulnerability.Vulnerability}})
		case detail.Code != nil:
			result.Code.Findings = append(result.Code.Findings, *detail.Code)
		}
		return nil
	}); err != nil {
		return count, err
	}
	return count, log.Render(output, result)
}

// started notices the first byte of an answer.
type started struct {
	io.Writer
	any bool
}

func (started *started) Write(data []byte) (int, error) {
	started.any = true
	return started.Writer.Write(data)
}

// stream sends a file while it is written. The export is recorded first, so
// that an interrupted one leaves a record too.
func (visit *visit) stream(event store.Event, name, contentType string, write func(io.Writer) error) error {
	event.Actor, event.Outcome = visit.who.Actor, store.OutcomeSuccess
	if err := visit.database.Audit(visit.ctx(), event); err != nil {
		return err
	}
	// An export may take longer than a page, but it still ends when the reader
	// leaves.
	page := visit.ctx()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(page), exportTime)
	defer cancel()
	defer context.AfterFunc(page, func() {
		if errors.Is(page.Err(), context.Canceled) {
			cancel()
		}
	})()
	visit.r = visit.r.WithContext(ctx)
	if err := http.NewResponseController(visit.w).SetWriteDeadline(time.Now().Add(exportTime)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	visit.w.Header().Set("Content-Type", contentType)
	if name != "" {
		visit.w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	output := &started{Writer: visit.w}
	err := write(output)
	if err == nil {
		return nil
	}
	if output.any {
		// Half a file must not look like a complete one, so the connection ends.
		slog.Error("an export stopped", "request_id", visit.id, "error", err)
		panic(http.ErrAbortHandler)
	}
	visit.w.Header().Del("Content-Disposition")
	return err
}

func (explorer explorer) exported(format string) store.Event {
	return store.Event{Action: "finding.export", EntityType: "finding", EntityID: "list", Changes: store.Changes{"format": set(format), "query": set(explorer.query.String())}}
}

// handleExportFindings sends the listed findings as CSV, JSON, or SARIF.
func (visit *visit) handleExportFindings(format string) error {
	explorer := visit.explorer()
	if explorer.problem != nil {
		return explorer.problem
	}
	return visit.stream(explorer.exported(format), "kubehunt-findings."+format, contentTypes[format], func(output io.Writer) error {
		_, err := explorer.write(output, format)
		return err
	})
}

func (visit *visit) handleFindingsCSV() error   { return visit.handleExportFindings(formatCSV) }
func (visit *visit) handleFindingsJSON() error  { return visit.handleExportFindings(formatJSON) }
func (visit *visit) handleFindingsSARIF() error { return visit.handleExportFindings(formatSARIF) }
