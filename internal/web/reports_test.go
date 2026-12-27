package web

import (
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// addReport stores a report through the form of a person, and returns its ID.
func (person *person) addReport(t testing.TB, values url.Values) int64 {
	t.Helper()
	form := url.Values{"name": {"Weekly"}, "source": {"findings"}, "format": {"html"}, "frequency": {"weekly"}, "weekday": {"1"}, "time": {"08:00"}, "timezone": {"Europe/Istanbul"}}
	for name, value := range values {
		form[name] = value
	}
	answer := person.post("/reports", form)
	if answer.Code != http.StatusSeeOther {
		t.Fatalf("report = %d %s", answer.Code, message(answer.Body.String()))
	}
	var id int64
	if _, err := fmt.Sscanf(answer.Header().Get("Location"), "/reports/%d", &id); err != nil {
		t.Fatal(err)
	}
	return id
}

var alerts = regexp.MustCompile(`(?s)role="alert">(.*?)<`)

func message(page string) string {
	if found := alerts.FindStringSubmatch(page); found != nil {
		return found[1]
	}
	return page[:min(len(page), 300)]
}

// files returns everything that reports made, the newest first.
func (console *console) files(t testing.TB) []store.ReportFile {
	t.Helper()
	files, err := console.database.ReportFiles(t.Context(), store.ReportFilter{Everyone: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func (console *console) content(t testing.TB, file store.ReportFile) string {
	t.Helper()
	reader, err := console.openReport(file.File)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != file.SHA256 || int64(len(data)) != file.Size {
		t.Errorf("%s has another checksum or size", file.Name)
	}
	return string(data)
}

func (console *console) runDue(t testing.TB) {
	t.Helper()
	if err := console.runReports(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// allowMail adds an email channel and the domains of recipients.
func (console *console) allowMail(t testing.TB, domains ...string) int64 {
	t.Helper()
	var id int64
	if err := console.database.Write(t.Context(), func(tx *store.Tx) (err error) {
		id, err = tx.CreateChannel(store.Channel{Name: "Mail", Kind: notify.Email, Config: json.RawMessage(`{"host":"smtp.example.com","port":587,"from":"kubehunt@example.com","to":["ops@example.com"]}`), Enabled: true})
		if err != nil {
			return err
		}
		return tx.SetDelivery(store.Delivery{Domains: domains})
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestWeeklyReportKeepsItsLocalTime(t *testing.T) {
	console, people := newAccountsIn(t, t.TempDir(), everyone)
	if _, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = console.shelf.close() })
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	// The clocks change on 28 March 2027.
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, berlin)
	console.database.Now = func() time.Time { return now }
	admin := people["admin"]
	admin.enter(t)
	admin.addReport(t, url.Values{"timezone": {"Europe/Berlin"}, "format": {"csv"}})
	end := now.AddDate(0, 0, 28)
	var made []string
	for ; now.Before(end); now = now.Add(30 * time.Minute) {
		console.runDue(t)
		if files := console.files(t); len(files) > len(made) {
			made = append(made, now.In(berlin).Format("Mon 2006-01-02 15:04"))
		}
		if now.Hour() == 0 && now.Minute() == 0 {
			admin.enter(t)
		}
	}
	if want := []string{"Mon 2027-03-15 08:00", "Mon 2027-03-22 08:00", "Mon 2027-03-29 08:00", "Mon 2027-04-05 08:00"}; !slices.Equal(made, want) {
		t.Errorf("made = %v", made)
	}
	// KubeHunt was off for two weeks. It makes one report, not two.
	now = now.AddDate(0, 0, 14)
	console.runDue(t)
	console.runDue(t)
	if files := console.files(t); len(files) != 5 {
		t.Errorf("%d files after a break", len(files))
	}
	// Files go after 30 days, on the disk too.
	old := console.files(t)[4]
	now = now.AddDate(0, 0, 10)
	if err := console.expireReports(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := console.openReport(old.File); !os.IsNotExist(err) {
		t.Errorf("an old file stays: %v", err)
	}
	if files := console.files(t); len(files) == 0 || len(files) == 5 {
		t.Errorf("%d files after the cleaning", len(files))
	}
}

func TestReportShowsWhatItsOwnerCanSeeNow(t *testing.T) {
	console, people := newAccounts(t, everyone)
	t.Cleanup(func() { _ = console.shelf.close() })
	console.history(t, 2, &shop{name: "production", seed: 1})
	analyst := people["analyst"]
	analyst.enter(t)
	now := console.database.Now()
	console.database.Now = func() time.Time { return now }
	for _, format := range []string{"csv", "json", "sarif", "html"} {
		analyst.addReport(t, url.Values{"format": {format}, "name": {format}})
	}
	board := analyst.addReport(t, url.Values{"source": {"dashboard"}, "dashboard": {"executive"}, "query": {"range=7d"}, "name": {"board"}})
	week := func() []store.ReportFile {
		t.Helper()
		now = now.AddDate(0, 0, 7)
		console.runDue(t)
		return console.files(t)[:5]
	}
	for _, file := range week() {
		if file.Problem != "" || !strings.Contains(console.content(t, file), "payments") {
			t.Errorf("%s lacks a namespace, or has a problem: %q", file.Name, file.Problem)
		}
	}
	// The role gets smaller, and so do the reports.
	user, err := console.database.UserByName(t.Context(), "analyst")
	if err != nil {
		t.Fatal(err)
	}
	change := func(edit func(*store.User)) {
		t.Helper()
		user, err = console.database.User(t.Context(), user.ID)
		if err != nil {
			t.Fatal(err)
		}
		edit(&user)
		if err := console.database.Write(t.Context(), func(tx *store.Tx) error { return tx.UpdateUser(user.ID, user.Version, user.Disabled, user.Bindings) }); err != nil {
			t.Fatal(err)
		}
	}
	change(func(user *store.User) {
		user.Bindings = []store.Binding{{Role: store.RoleAnalyst, Namespaces: []string{"checkout"}}}
	})
	for _, file := range week() {
		content := console.content(t, file)
		if !strings.Contains(content, "checkout") || strings.Contains(content, "payments") {
			t.Errorf("%s shows another namespace", file.Name)
		}
	}
	// A person without an account gets no more reports, and administrators know.
	count := len(console.files(t))
	change(func(user *store.User) { user.Disabled = true })
	now = now.AddDate(0, 0, 7)
	console.runDue(t)
	items, err := console.database.Reports(t.Context(), store.ReportFilter{Everyone: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.Enabled || !strings.Contains(item.Problem, "is off") {
			t.Errorf("%s goes on: %q", item.Name, item.Problem)
		}
	}
	if len(console.files(t)) != count {
		t.Error("a report was made for a disabled account")
	}
	admin := people["admin"]
	admin.enter(t)
	if page := admin.get("/").Body.String(); !strings.Contains(page, "The report &#34;csv&#34; of analyst was stopped") {
		t.Error("nobody told the administrators")
	}
	// Administrators can stop the reports of others, but not change them.
	if answer := admin.post(reportURL(board), url.Values{"name": {"Mine"}, "format": {"html"}, "frequency": {"daily"}, "time": {"08:00"}, "version": {"2"}}); !strings.Contains(answer.Body.String(), "Only the owner") {
		t.Errorf("another person changed the report: %d", answer.Code)
	}
	if answer := admin.post(reportURL(board)+"/enable", url.Values{"enabled": {"yes"}}); answer.Code != http.StatusForbidden {
		t.Errorf("another person started the report: %d", answer.Code)
	}
	scoped := people["scoped"]
	scoped.enter(t)
	file := console.files(t)[0]
	for _, path := range []string{reportURL(board), fmt.Sprintf("/reports/files/%d", file.ID)} {
		if answer := scoped.get(path); answer.Code != http.StatusNotFound {
			t.Errorf("%s for another person = %d", path, answer.Code)
		}
	}
	if answer := admin.get(fmt.Sprintf("/reports/files/%d", file.ID)); answer.Code != http.StatusOK || !strings.HasPrefix(answer.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("download = %d", answer.Code)
	}
}

func TestReportsGoOnlyToAllowedDomains(t *testing.T) {
	console, people := newAccounts(t, everyone)
	t.Cleanup(func() { _ = console.shelf.close() })
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, target, oneFinding())
	channel := fmt.Sprint(console.allowMail(t, "example.com"))
	now := console.database.Now()
	console.database.Now = func() time.Time { return now }
	admin := people["admin"]
	admin.enter(t)
	for _, recipients := range []string{"", "eve@evil.example", "ops@example.com, eve@sub.example.com", "eve@example.com.evil.example", "not an address"} {
		answer := admin.post("/reports", url.Values{"name": {"Weekly"}, "source": {"findings"}, "format": {"html"}, "frequency": {"daily"}, "time": {"08:00"}, "channel": {channel}, "recipients": {recipients}})
		if answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), `role="alert"`) {
			t.Errorf("%q is accepted: %d", recipients, answer.Code)
		}
	}
	admin.addReport(t, url.Values{"channel": {channel}, "recipients": {"Boss@Example.com ops@example.com"}, "frequency": {"daily"}})
	messages := func() []notify.Message {
		t.Helper()
		items, err := console.database.Notifications(t.Context(), store.NotificationFilter{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		result := make([]notify.Message, len(items))
		for index, item := range items {
			if err := json.Unmarshal(item.Message, &result[index]); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	now = now.AddDate(0, 0, 1)
	console.runDue(t)
	sent := messages()
	if len(sent) != 1 || len(sent[0].To) != 2 || sent[0].File == nil || sent[0].Kind != notify.KindReport {
		t.Fatalf("messages = %+v", sent)
	}
	// The body has totals only. The details are in the file.
	if text := sent[0].Summary + sent[0].Note + sent[0].Monitor; !strings.Contains(text, "1 finding: 1 critical") || strings.Contains(text, "Problem") || strings.Contains(text, "shop") || len(sent[0].Findings) > 0 {
		t.Errorf("body = %q", text)
	}
	// The list of domains gets shorter after the report was saved.
	admin.enter(t)
	if answer := admin.post("/settings/reports", url.Values{"domains": {"example.org"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code)
	}
	now = now.AddDate(0, 0, 1)
	console.runDue(t)
	if files := console.files(t); len(messages()) != 1 || len(files) != 2 || !strings.Contains(files[0].Problem, "may not go to Boss@Example.com") {
		t.Errorf("sent anyway, or without a reason: %+v", files)
	}
	admin.enter(t)
	if answer := admin.post("/settings/reports", url.Values{"domains": {"*.example.org"}}); answer.Code != http.StatusBadRequest {
		t.Errorf("a pattern as a domain = %d", answer.Code)
	}
}

func TestReportNeedsASensibleSchedule(t *testing.T) {
	console, people := newAccounts(t, everyone)
	if _, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	admin := people["admin"]
	admin.enter(t)
	for name, change := range map[string]url.Values{
		"once an hour":        {"frequency": {"cron"}, "cron": {"*/10 * * * *"}},
		"five fields":         {"frequency": {"cron"}, "cron": {"0 8 *"}},
		"time such as":        {"time": {"late"}},
		"time zone":           {"timezone": {"Mars/Base"}},
		"name with up to":     {"name": {" "}},
		"these formats":       {"format": {"docx"}},
		"no cluster named":    {"query": {"cluster=other"}},
		"not fixed dates":     {"source": {"dashboard"}, "dashboard": {"executive"}, "query": {"range=custom&from=2026-01-01&to=2026-01-02"}},
		"formats: pdf, html.": {"source": {"dashboard"}, "dashboard": {"executive"}, "format": {"csv"}},
	} {
		form := url.Values{"name": {"Weekly"}, "source": {"findings"}, "format": {"html"}, "frequency": {"weekly"}, "weekday": {"1"}, "time": {"08:00"}}
		for field, value := range change {
			form[field] = value
		}
		if answer := admin.post("/reports", form); !strings.Contains(message(answer.Body.String()), name) {
			t.Errorf("%s: %d %s", name, answer.Code, message(answer.Body.String()))
		}
	}
	for _, expression := range []string{"30 7 * * *", "0 8 * * 1", "15 23 28 * *", "0 8 * * 1-5"} {
		timing := newTiming(expression)
		if again, err := timing.expression(); err != nil || again != expression {
			t.Errorf("%s becomes %s %v (%s)", expression, again, err, timing.Text())
		}
	}
	// A later cluster never joins a report by itself.
	id := admin.addReport(t, nil)
	items, err := console.database.Reports(t.Context(), store.ReportFilter{ID: id, Everyone: true})
	if err != nil || !strings.Contains(items[0].Query, "cluster=test") {
		t.Errorf("query = %+v %v", items, err)
	}
}

func TestFailedReportIsTriedAgain(t *testing.T) {
	console, people := newAccounts(t, everyone)
	if _, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = console.shelf.close() })
	now := console.database.Now()
	console.database.Now = func() time.Time { return now }
	admin := people["admin"]
	admin.enter(t)
	admin.addReport(t, url.Values{"format": {"csv"}})
	if _, err := console.shelf.open(""); err != nil {
		t.Fatal(err)
	}
	// Files cannot be written any more.
	root := console.shelf.root
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	now = now.AddDate(0, 0, 7)
	for range reportAttempts {
		if files := console.files(t); len(files) != 0 {
			t.Fatal("the failure is told too early")
		}
		console.runDue(t)
		now = now.Add(reportRetry)
	}
	files := console.files(t)
	if len(files) != 1 || files[0].File != "" || files[0].Problem == "" || strings.Contains(files[0].Problem, "closed") {
		t.Errorf("files = %+v", files)
	}
	items, err := console.database.Reports(t.Context(), store.ReportFilter{Everyone: true})
	if err != nil || !items[0].Enabled || items[0].NextRun.Before(now.Add(time.Hour)) {
		t.Errorf("the next run is lost: %+v %v", items, err)
	}
}

func TestExportsAreSafeAndRecorded(t *testing.T) {
	console, people := newAccounts(t, everyone)
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	result := &domain.ScanResult{}
	titles := []string{`=HYPERLINK("https://evil.example","x")`, "+1+cmd()", "-1+1", "@SUM(A1)", "\tx", "<script>alert(1)</script>"}
	for index, title := range titles {
		result.Findings = append(result.Findings, domain.Finding{RuleID: fmt.Sprintf("KH-%d", index), Title: title, Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Kind: "Pod", Namespace: "shop", Name: "web"}})
	}
	give(t, target, result)
	admin := people["admin"]
	admin.enter(t)
	rows, err := csv.NewReader(admin.get("/findings.csv").Body).ReadAll()
	if err != nil || len(rows) != len(titles)+1 {
		t.Fatal(len(rows), err)
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Errorf("a spreadsheet would calculate %q", cell)
			}
		}
	}
	for path, action := range map[string]string{
		"/findings.csv": "finding.export", "/findings.json": "finding.export", "/findings.sarif": "finding.export", "/findings/report": "finding.export", "/findings/report?format=html": "finding.export",
		"/dashboards/executive/report": "dashboard.export", "/dashboards/executive/export": "dashboard.export", "/dashboards/executive/widgets/" + firstWidget(t, console) + ".csv": "widget.export",
	} {
		answer := admin.get(path)
		if answer.Code != http.StatusOK {
			t.Errorf("%s = %d %s", path, answer.Code, message(answer.Body.String()))
			continue
		}
		events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Limit: 1})
		if err != nil || events[0].Action != action || events[0].Actor.Name != "admin" {
			t.Errorf("%s left %+v %v", path, events, err)
		}
		if strings.Contains(path, "report") {
			checkOffline(t, path, answer.Body.String())
			if policy := answer.Header().Get("Content-Security-Policy"); !strings.HasPrefix(policy, "default-src 'none'") {
				t.Errorf("%s has the policy %q", path, policy)
			}
		}
	}
	if answer := admin.get("/findings/report?format=pdf"); answer.Code != http.StatusNotFound {
		t.Errorf("a PDF without a browser = %d", answer.Code)
	}
}

func firstWidget(t testing.TB, console *console) string {
	t.Helper()
	visit := &visit{console: console}
	board, err := visit.board("executive")
	if err != nil {
		t.Fatal(err)
	}
	return board.Definition.Widgets[0].ID
}

var outside = regexp.MustCompile(`(?i)(src|href|action|xlink:href)="?[^"#]*(https?:|//)|url\(|@import|<(img|link|iframe|object|embed)\b`)

// checkOffline makes sure that a report needs nothing from a network.
func checkOffline(t testing.TB, name, page string) {
	t.Helper()
	if found := outside.FindString(page); found != "" {
		t.Errorf("%s loads something: %s", name, found)
	}
	for _, want := range []string{"Clusters", "Scope", "Filter", "Not assessed", "Created", "@page", "</html>"} {
		if !strings.Contains(page, want) {
			t.Errorf("%s lacks %q", name, want)
		}
	}
	if strings.Contains(page, "<script>alert") || strings.Contains(page, "style=") {
		t.Errorf("%s has code from a finding, or a style that its policy blocks", name)
	}
}

func TestReportNamesWhatWasNotAssessed(t *testing.T) {
	target, err := newDashboard(t.Context(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if page := get(t, target.Handler(), "/findings/report").Body.String(); !strings.Contains(page, "Nothing was assessed yet") {
		t.Error("an empty console looks clean")
	}
	give(t, target, &domain.ScanResult{Coverage: []domain.CategoryCoverage{{Category: domain.OWASPCategory{ID: "K03"}, Status: domain.CoverageNotAssessed, Limitations: []string{"Secrets cannot be listed"}}}})
	page := get(t, target.Handler(), "/findings/report").Body.String()
	for _, want := range []string{"K03", "Secrets cannot be listed", "Images were not scanned", "No finding matches the filter"} {
		if !strings.Contains(page, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	checkOffline(t, "report", page)
}

// TestLargeExportStaysSmallInMemory writes 100,000 of 100,010 rows.
func TestLargeExportStaysSmallInMemory(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement")
	}
	console, people := newAccountsIn(t, t.TempDir(), everyone)
	t.Cleanup(func() { _ = console.shelf.close() })
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, target, oneFinding())
	direct, err := sql.Open("sqlite", console.database.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	columns := "cluster_id, source, rule, title, severity, severity_rank, category, kind, namespace, name, object, state, first_seen, last_seen, observed_scope, payload"
	if _, err := direct.Exec(`WITH RECURSIVE step(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM step WHERE n < 100009) INSERT INTO findings (id, key, ` + columns + `) SELECT id || n, key || n, ` + columns + ` FROM findings, step`); err != nil {
		t.Fatal(err)
	}
	admin := people["admin"]
	admin.enter(t)
	for _, format := range []string{"csv", "json"} {
		admin.addReport(t, url.Values{"format": {format}, "name": {format}})
	}
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	stop, highest := make(chan struct{}), make(chan uint64)
	go func() {
		most := uint64(0)
		for {
			var now runtime.MemStats
			runtime.ReadMemStats(&now)
			most = max(most, now.HeapInuse)
			select {
			case <-stop:
				highest <- most
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	start := time.Now()
	later := console.database.Now().AddDate(0, 0, 7)
	console.database.Now = func() time.Time { return later }
	console.runDue(t)
	close(stop)
	used := int64(<-highest) - int64(before.HeapInuse)
	t.Logf("two files in %v with %d MB", time.Since(start).Round(time.Millisecond), used>>20)
	if used > 200<<20 {
		t.Errorf("the export needs %d MB", used>>20)
	}
	for _, file := range console.files(t) {
		if file.Rows != exportLimit || file.Total != 100010 {
			t.Errorf("%s has %d of %d rows", file.Name, file.Rows, file.Total)
		}
		if content := console.content(t, file); !strings.Contains(content, "Only the first 100,000 of 100,010 findings") {
			t.Errorf("%s hides that rows are missing", file.Name)
		}
	}
	admin.enter(t)
	if page := admin.get("/findings").Body.String(); !strings.Contains(page, "A file holds the first 100,000 findings.") {
		t.Error("the page hides the limit")
	}
}

// TestPDF needs a browser. KUBEHUNT_CHROMIUM holds its path.
func TestPDF(t *testing.T) {
	path := os.Getenv("KUBEHUNT_CHROMIUM")
	if path == "" {
		t.Skip("set KUBEHUNT_CHROMIUM to test PDF files")
	}
	console, people := newAccounts(t, everyone)
	t.Cleanup(func() { _ = console.shelf.close() })
	console.history(t, 2, &shop{name: "production", seed: 1})
	var err error
	if console.printer, err = newPrinter(path); err != nil {
		t.Fatal(err)
	}
	admin := people["admin"]
	admin.enter(t)
	if answer := admin.get("/findings/report?format=pdf&paper=Letter"); answer.Code != http.StatusOK || !strings.HasPrefix(answer.Body.String(), "%PDF-") {
		t.Fatalf("PDF = %d %s", answer.Code, message(answer.Body.String()))
	}
	admin.addReport(t, url.Values{"format": {"pdf"}})
	later := console.database.Now().AddDate(0, 0, 7)
	console.database.Now = func() time.Time { return later }
	console.runDue(t)
	if file := console.files(t)[0]; file.Format != "pdf" || file.Problem != "" || !strings.HasPrefix(console.content(t, file), "%PDF-") {
		t.Errorf("file = %+v", file)
	}
}

func TestBrokenBrowserLeavesAnHTMLReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	console, people := newAccounts(t, everyone)
	if _, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = console.shelf.close() })
	path := filepath.Join(t.TempDir(), "browser")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var err error
	if console.printer, err = newPrinter(path); err != nil {
		t.Fatal(err)
	}
	admin := people["admin"]
	admin.enter(t)
	admin.addReport(t, url.Values{"format": {"pdf"}})
	later := console.database.Now().AddDate(0, 0, 7)
	console.database.Now = func() time.Time { return later }
	console.runDue(t)
	if file := console.files(t)[0]; file.Format != "html" || !strings.Contains(file.Problem, "could not make the PDF") || !strings.Contains(console.content(t, file), "</html>") {
		t.Errorf("file = %+v", file)
	}
	if _, err := newPrinter(path + "-missing"); err == nil {
		t.Error("a missing browser is accepted")
	}
}

func TestCrashLeavesNoFileBehind(t *testing.T) {
	directory := t.TempDir()
	console, people := newAccountsIn(t, directory, everyone)
	if _, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = console.shelf.close() })
	admin := people["admin"]
	admin.enter(t)
	admin.addReport(t, url.Values{"format": {"csv"}})
	later := console.database.Now().AddDate(0, 0, 7)
	console.database.Now = func() time.Time { return later }
	console.runDue(t)
	lost, other := filepath.Join(directory, "reports", "lost.report"), filepath.Join(directory, "reports", "notes.txt")
	for _, path := range []string{lost, other} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := console.sweepReports(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lost); !os.IsNotExist(err) {
		t.Error("the lost file stays")
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("a file of somebody else is gone")
	}
	console.content(t, console.files(t)[0])
}
