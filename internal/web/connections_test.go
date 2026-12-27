package web

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/connect"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const hiddenToken = "tok-en-that-must-stay-secret"

func TestConnectionsFromStartToEnd(t *testing.T) {
	t.Setenv("KUBEHUNT_SPLUNK_TOKEN", hiddenToken)
	console, people := newAccounts(t, everyone)
	admin := people["admin"]
	console.history(t, 1, &shop{name: "prod", seed: 1})
	form := url.Values{"kind": {connect.Splunk}, "name": {"Main <SIEM>"}, "url": {"https://splunk.example.com:8088"}, "index": {"security"}, "q": {"severity:>=high"}}

	// The token itself is refused, and never comes back.
	form.Set("secret", hiddenToken)
	answer := admin.post(connectionsPath, form)
	if answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), "not the secret itself") {
		t.Fatalf("a secret as text: %d", answer.Code)
	}
	form.Set("secret", "env:KUBEHUNT_SPLUNK_TOKEN")
	form.Set("q", "state:open")
	if answer = admin.post(connectionsPath, form); !strings.Contains(answer.Body.String(), "changes with the work") {
		t.Error("a condition on the state passes")
	}
	form.Set("q", "severity:>=high")
	if answer = admin.post(connectionsPath, form); answer.Code != http.StatusSeeOther {
		t.Fatalf("create: %d", answer.Code)
	}
	item, err := console.database.Connection(t.Context(), 1)
	if err != nil || item.Enabled {
		t.Fatalf("a new connection is on: %+v, %v", item, err)
	}
	for _, address := range []string{connectionsPath, connectionsPath + "/1", apiPrefix + "connections", apiPrefix + "connections/1", "/settings/audit", connectionsPath + "/1/savedsearches.conf", connectionsPath + "/1/dashboard.xml"} {
		answer := admin.get(address)
		if answer.Code != http.StatusOK || strings.Contains(answer.Body.String(), hiddenToken) || strings.Contains(answer.Body.String(), "<SIEM>") && !strings.HasPrefix(address, apiPrefix) {
			t.Errorf("%s: %d, or it shows the token or a raw name", address, answer.Code)
		}
	}
	dashboard := admin.get(connectionsPath + "/1/dashboard.xml").Body
	decoder := xml.NewDecoder(bytes.NewReader(dashboard.Bytes()))
	for {
		if _, err := decoder.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("the dashboard is no XML: %v", err)
		}
	}
	if text := dashboard.String(); !strings.Contains(text, `index=&#34;security&#34; sourcetype=&#34;kubehunt:finding&#34;`) {
		t.Errorf("dashboard %s", text)
	}

	for name := range people {
		if name == "admin" {
			continue
		}
		for _, address := range []string{connectionsPath, connectionsPath + "/1", connectionsPath + "/1/dashboard.xml", apiPrefix + "connections", apiPrefix + "tickets"} {
			if answer := people[name].get(address); answer.Code != http.StatusForbidden {
				t.Errorf("%s opens %s: %d", name, address, answer.Code)
			}
		}
		if answer := people[name].post(connectionsPath+"/1/turn", url.Values{"version": {"1"}, "enabled": {"yes"}}); answer.Code != http.StatusForbidden {
			t.Errorf("%s turns a connection on: %d", name, answer.Code)
		}
	}

	if answer = admin.post(connectionsPath+"/1/turn", url.Values{"version": {"1"}, "enabled": {"yes"}}); answer.Code != http.StatusSeeOther {
		t.Fatalf("turn on: %d", answer.Code)
	}
	if answer = admin.post(connectionsPath+"/1/delete", url.Values{"confirm": {"something"}}); answer.Code != http.StatusBadRequest {
		t.Errorf("deleted without the name: %d", answer.Code)
	}

	// The operator did not open a directory for files.
	if answer = admin.post(connectionsPath, url.Values{"kind": {connect.File}, "name": {"File"}, "file": {"a.json"}}); !strings.Contains(answer.Body.String(), "--export-dir") {
		t.Error("a file passes without a directory")
	}
	console.connections.Exports = t.TempDir()
	if answer = admin.post(connectionsPath, url.Values{"kind": {connect.File}, "name": {"File"}, "file": {"a.json"}}); answer.Code != http.StatusSeeOther {
		t.Fatalf("file: %d", answer.Code)
	}
	if answer = admin.post(connectionsPath+"/2/try", nil); !strings.Contains(answer.Body.String(), "The connection works") {
		t.Errorf("try: %d", answer.Code)
	}
	if files, err := filepath.Glob(filepath.Join(console.connections.Exports, "a.json")); err != nil || len(files) != 1 {
		t.Errorf("the test wrote no file: %v, %v", files, err)
	}
}

// A person with a limited role can open a ticket only for what they can change,
// and learns nothing about the other objects of the ticket.
func TestTicketsOfFindings(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 1, &shop{name: "prod", seed: 1})
	if err := console.database.Write(t.Context(), func(tx *store.Tx) error {
		id, err := tx.CreateConnection(store.Connection{Name: "Issues", Kind: connect.GitHub, Config: json.RawMessage(`{"repository":"acme/ops","ticket_per":"cause"}`)})
		if err != nil {
			return err
		}
		return tx.TurnConnection(id, true, 1)
	}); err != nil {
		t.Fatal(err)
	}
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Access: store.Everything, Now: console.now()}, store.Page{Sort: "risk", Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	for name, person := range people {
		seen := map[int]int{}
		for _, item := range items[:min(len(items), 60)] {
			answer := person.json(http.MethodPost, apiPrefix+"findings/"+item.ID+"/tickets", `{"connection_id":1}`)
			seen[answer.Code]++
			if answer.Code == http.StatusAccepted && !strings.Contains(answer.Body.String(), `"title":""`) {
				t.Errorf("%s reads a title: %s", name, answer.Body)
			}
		}
		t.Logf("%s: %v", name, seen)
		if name == "viewer" && seen[http.StatusForbidden] == 0 || name == "admin" && seen[http.StatusAccepted] == 0 {
			t.Errorf("%s: %v", name, seen)
		}
	}
	tickets, err := console.database.Tickets(t.Context(), store.TicketFilter{})
	if err != nil || len(tickets) == 0 {
		t.Fatal(tickets, err)
	}
	page := people["analyst"].get("/findings?cluster=all&open=" + items[0].ID).Body.String()
	if !strings.Contains(page, "Issues") || !strings.Contains(page, "on its way") {
		t.Error("the finding does not show its ticket")
	}
}
