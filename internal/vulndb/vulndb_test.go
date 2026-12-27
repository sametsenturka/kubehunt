package vulndb

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/image"
)

const (
	cvssCritical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	cvssMedium   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
)

func fixtures(t *testing.T, requests *atomic.Int32, epss bool) *httptest.Server {
	t.Helper()
	archives := map[string][]string{
		"Alpine": {
			`{"id":"ALPINE-CVE-2024-1","upstream":["CVE-2024-1"],"details":"openssl issue","severity":[{"type":"CVSS_V3","score":"` + cvssCritical + `"}],"affected":[{"package":{"name":"openssl","ecosystem":"Alpine:v3.19"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.1.4-r5"}]}]},{"package":{"name":"openssl","ecosystem":"Alpine:v3.18"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9"}]}]}]}`,
			`{"id":"ALPINE-CVE-2024-9","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"name":"openssl","ecosystem":"Alpine:v3.19"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
		},
		"Debian": {
			`{"id":"DEBIAN-CVE-2024-5","upstream":["CVE-2024-5"],"severity":[{"type":"CVSS_V3","score":"` + cvssCritical + `"}],"affected":[{"package":{"name":"glibc","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u7"}]}]}]}`,
			`{"id":"DLA-1-1","upstream":["CVE-2024-5","CVE-2024-6"],"summary":"glibc - security update","affected":[{"package":{"name":"glibc","ecosystem":"Debian:10"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.28-10+deb10u4"}]}]},{"package":{"name":"glibc","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9"}]}]}]}`,
		},
		"Go": {
			`{"id":"GO-2024-1","aliases":["CVE-2024-2","GHSA-x"],"summary":"go record","affected":[{"package":{"name":"example.com/m","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"},{"introduced":"1.3.0"},{"fixed":"1.3.5"}]}]}]}`,
			`{"id":"GHSA-x","aliases":["CVE-2024-2"],"summary":"ghsa record","severity":[{"type":"CVSS_V3","score":"` + cvssMedium + `"}],"affected":[{"package":{"name":"example.com/m","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.3.0"},{"fixed":"1.3.5"}]}]}]}`,
			`{"id":"GO-2024-3","affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.22.2"}]}]}]}`,
		},
	}
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		switch {
		case request.URL.Path == "/kev":
			io.WriteString(writer, `{"dateReleased":"2026-12-23T17:48:01.4745Z","vulnerabilities":[{"cveID":"CVE-2024-2"}]}`)
		case request.URL.Path == "/epss" && epss:
			compressed := gzip.NewWriter(writer)
			io.WriteString(compressed, "#model_version:v1,score_date:2026-12-25T12:00:00Z\ncve,epss,percentile\nCVE-2024-1,0.5,0.9\n")
			compressed.Close()
		case strings.HasSuffix(request.URL.Path, "/all.zip"):
			var buffer bytes.Buffer
			archive := zip.NewWriter(&buffer)
			for _, record := range archives[strings.Split(request.URL.Path, "/")[1]] {
				id := strings.Split(record, `"`)[3]
				file, _ := archive.Create(id + ".json")
				io.WriteString(file, record)
			}
			archive.Close()
			writer.Write(buffer.Bytes())
		default:
			http.NotFound(writer, request)
		}
	}))
}

func open(server *httptest.Server, dir string) *Database {
	return &Database{Dir: dir, OSVURL: server.URL, KEVURL: server.URL + "/kev", EPSSURL: server.URL + "/epss"}
}

func TestMatchUsesReleaseRangesAndExploitationData(t *testing.T) {
	var requests atomic.Int32
	server := fixtures(t, &requests, true)
	defer server.Close()
	database := open(server, t.TempDir())
	if err := database.Load(context.Background(), []string{"Alpine", "Go"}); err != nil {
		t.Fatal(err)
	}
	packages := []image.Package{
		{Ecosystem: "Alpine", Release: "v3.19", Name: "openssl", Installed: "libssl3", Version: "3.1.4-r2"},
		{Ecosystem: "Alpine", Release: "v3.19", Name: "openssl", Installed: "libcrypto3", Version: "3.1.4-r2"},
		{Ecosystem: "Go", Name: "example.com/m", Installed: "example.com/m", Version: "1.3.1", Path: "bin/a"},
		{Ecosystem: "Go", Name: "example.com/m", Installed: "example.com/m", Version: "1.2.5", Path: "bin/b"},
		{Ecosystem: "Go", Name: "stdlib", Installed: "stdlib", Version: "1.22.0-rc.1"},
		{Ecosystem: "Go", Name: "example.com/m", Installed: "example.com/m", Version: "not-a-version"},
	}
	found, incomparable := database.Match(packages)
	if len(found) != 3 || incomparable != 1 {
		t.Fatalf("incomparable = %d, found = %+v", incomparable, found)
	}
	byID := map[string]domain.Vulnerability{}
	for _, item := range found {
		byID[item.ID] = item
	}
	openssl := byID["CVE-2024-1"]
	if openssl.Severity != domain.SeverityCritical || openssl.FixedVersion != "3.1.4-r5" || openssl.EPSS != 0.5 || openssl.Package != "openssl (libssl3, libcrypto3)" {
		t.Errorf("openssl = %+v", openssl)
	}
	// The Go and GitHub records describe one CVE. The merged entry keeps the severity.
	module := byID["CVE-2024-2"]
	if module.Severity != domain.SeverityMedium || !module.KnownExploited || module.FixedVersion != "1.3.5" {
		t.Errorf("module = %+v", module)
	}
	if byID["GO-2024-3"].Severity != domain.SeverityUnknown {
		t.Errorf("a record without severity must stay unknown: %+v", byID["GO-2024-3"])
	}
}

func TestCacheOfflineAndStale(t *testing.T) {
	var requests atomic.Int32
	server := fixtures(t, &requests, false)
	dir := t.TempDir()
	if err := open(server, dir).Load(context.Background(), []string{"Go"}); err != nil {
		t.Fatal(err)
	}
	before := requests.Load()
	cached := open(server, dir)
	if err := cached.Load(context.Background(), []string{"Go"}); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != before+1 { // only the unavailable EPSS file is retried
		t.Errorf("requests = %d, want %d", requests.Load(), before+1)
	}
	if status := cached.Status(); status.EPSS || !status.KEV || len(status.Warnings) != 1 {
		t.Errorf("status = %+v", status)
	}
	if status := cached.Status(); status.KEVDate != "2026-12-23" || status.EPSSDate != "" {
		t.Errorf("dates = %q and %q", status.KEVDate, status.EPSSDate)
	}
	server.Close()

	offline := open(server, dir)
	offline.Offline = true
	offline.Now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
	if err := offline.Load(context.Background(), []string{"Go"}); err != nil {
		t.Fatal(err)
	}
	if !offline.Status().Stale {
		t.Error("old data must be marked stale")
	}
	if err := offline.Load(context.Background(), []string{"Alpine"}); err == nil {
		t.Error("missing offline data must be an error, not an empty result")
	}
}

func TestDebianReleasesWithoutCVERecordsUseNotices(t *testing.T) {
	var requests atomic.Int32
	server := fixtures(t, &requests, true)
	defer server.Close()
	database := open(server, t.TempDir())
	if err := database.Load(context.Background(), []string{"Debian"}); err != nil {
		t.Fatal(err)
	}
	glibc := func(release, version string) []image.Package {
		return []image.Package{{Ecosystem: "Debian", Release: release, Name: "glibc", Installed: "libc6", Version: version}}
	}
	old, _ := database.Match(glibc("10", "2.28-10"))
	if len(old) != 2 || old[0].ID != "CVE-2024-5" || old[0].Severity != domain.SeverityCritical || old[1].Severity != domain.SeverityUnknown {
		t.Errorf("Debian 10 = %+v", old)
	}
	if notes := database.Notes(glibc("10", "2.28-10")); len(notes) != 1 || !strings.Contains(notes[0], "out of support") {
		t.Errorf("Debian 10 notes = %v", notes)
	}
	if current, _ := database.Match(glibc("12", "2.36-9+deb12u7")); len(current) != 0 {
		t.Errorf("a notice must not override the CVE record: %+v", current)
	}
	if notes := database.Notes(glibc("99", "1")); len(notes) != 1 || !strings.Contains(notes[0], "does not cover") {
		t.Errorf("unknown release notes = %v", notes)
	}
}
