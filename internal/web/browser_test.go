package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/connect"
	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/monitor"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// TestBrowserFixture serves two made-up clusters with 60 days of history, to look
// at the console in a browser. KUBEHUNT_FIXTURE holds the address.
func TestBrowserFixture(t *testing.T) {
	address := os.Getenv("KUBEHUNT_FIXTURE")
	if address == "" {
		t.Skip("set KUBEHUNT_FIXTURE=127.0.0.1:8090 to look at the console")
	}
	database, err := store.Open(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	console, err := newConsole(context.Background(), database, ai.NewOpenAICompatibleClient())
	if err != nil {
		t.Fatal(err)
	}
	console.exampleMonitors(t)
	console.exampleRules(t)
	console.history(t, 60, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 40})
	console.deliver(t)
	console.exampleConnections(t)
	console.exampleSignals(t, 30)
	console.exampleModel(t).pause = 1500 * time.Millisecond
	database.Now = time.Now
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("console at http://%s", address)
	if path := os.Getenv("KUBEHUNT_CHROMIUM"); path != "" {
		if console.printer, err = newPrinter(path); err != nil {
			t.Fatal(err)
		}
	}
	defer console.shelf.close()
	go console.makeReports(t.Context())
	server := &http.Server{Handler: console.handler, ReadHeaderTimeout: time.Second}
	time.AfterFunc(55*time.Minute, func() { _ = server.Close() })
	_ = server.Serve(listener)
}

// exampleConnections has a system for events that works, one that does not, and
// one with tickets in every state.
func (console *console) exampleConnections(t testing.TB) {
	t.Helper()
	console.connections.Exports = t.TempDir()
	open, err := query.Parse(store.FindingSchema, "state:open severity:critical")
	if err != nil {
		t.Fatal(err)
	}
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Query: open, Access: store.Everything, Now: console.now()}, store.Page{Sort: "risk", Limit: 12})
	if err != nil {
		t.Fatal(err)
	}
	if err := console.database.Write(t.Context(), func(tx *store.Tx) error {
		now := tx.Now
		add := func(name, kind, config string) (int64, error) {
			id, err := tx.CreateConnection(store.Connection{Name: name, Kind: kind, Config: json.RawMessage(config), CreatedBy: "admin"})
			if err != nil {
				return 0, err
			}
			for day := 29; day >= 0; day-- {
				tx.Now = now.AddDate(0, 0, -day)
				if err := tx.Delivered(id, (day*37+int(id)*11)%19+3); err != nil {
					return 0, err
				}
			}
			return id, tx.TurnConnection(id, true, 1)
		}
		splunk, err := add("Splunk Cloud", connect.Splunk, `{"url":"https://http-inputs-example.splunkcloud.com","secret":"env:KUBEHUNT_SPLUNK_TOKEN","index":"security"}`)
		if err != nil {
			return err
		}
		lake, err := add("Data lake", connect.HTTP, `{"url":"https://lake.example.com/kubehunt","secret":"env:KUBEHUNT_LAKE_TOKEN"}`)
		if err != nil {
			return err
		}
		if err := tx.ConnectionFailed(lake, "the target answered with status 503", now.Add(time.Minute)); err != nil {
			return err
		}
		desk, err := add("Security project", connect.Jira, `{"url":"https://example.atlassian.net","username":"kubehunt@example.com","secret":"env:KUBEHUNT_JIRA_TOKEN","project":"SEC","issue_type":"Task","ticket_per":"cause","automatic":true,"daily_limit":20,"close":true}`)
		if err != nil {
			return err
		}
		for index, item := range items {
			ticket, err := tx.WantTicket(store.Ticket{ConnectionID: desk, Key: item.ID, Title: "[" + item.Severity + "] " + item.Title + ": " + item.Object, OpenedBy: "KubeHunt"}, []string{item.ID})
			if err != nil {
				return err
			}
			state, remote := store.TicketOpen, "In progress"
			switch {
			case index >= 10:
				continue
			case index >= 6:
				state, remote = store.TicketDone, "Done"
			}
			ref := fmt.Sprint("SEC-", 41+index)
			if err := tx.SaveTicket(store.Ticket{ID: ticket, State: state, Ref: ref, URL: "https://example.atlassian.net/browse/" + ref, Remote: remote, Told: store.ToldOpen}); err != nil {
				return err
			}
		}
		return tx.Delivered(splunk, 1)
	}); err != nil {
		t.Fatal(err)
	}
}

// exampleMonitors has a monitor of each kind, and one that nobody hears.
func (console *console) exampleMonitors(t testing.TB) {
	t.Helper()
	database := console.database
	if err := database.Write(t.Context(), func(tx *store.Tx) error {
		for _, channel := range []store.Channel{
			{Name: "Security team", Kind: notify.Email, Config: json.RawMessage(`{"host":"smtp.example.com","port":587,"from":"kubehunt@example.com","to":["security@example.com"]}`)},
			{Name: "#k8s-security", Kind: notify.Slack, Config: json.RawMessage(`{"url":"env:KUBEHUNT_SLACK_URL"}`)},
			{Name: "On call", Kind: notify.PagerDuty, Config: json.RawMessage(`{"region":"eu","secret":"file:pagerduty-key"}`)},
		} {
			channel.Enabled = true
			if _, err := tx.CreateChannel(channel); err != nil {
				return err
			}
		}
		for _, item := range []store.Monitor{
			{Name: "New exploited vulnerabilities", Kind: monitor.New, Query: "exploited:yes", Config: json.RawMessage(`{}`), Channels: []int64{2, 3}, Message: "Look at the patch plan first."},
			{Name: "Too many critical findings", Kind: monitor.Threshold, Query: "severity:critical", Config: json.RawMessage(`{"metric":"open","alarm":35,"warning":28,"alarm_recovery":32}`), Channels: []int64{1, 2}},
			{Name: "Findings grow quickly", Kind: monitor.Change, Config: json.RawMessage(`{"metric":"open","days":7,"percent":true,"alarm":50,"warning":10}`), Channels: []int64{1}},
			{Name: "Unusual day", Kind: monitor.Anomaly, Config: json.RawMessage(`{}`), Channels: []int64{2}},
			{Name: "Late fixes", Kind: monitor.Target, Query: "severity:critical", Config: json.RawMessage(`{"soon":true,"repeat_hours":24}`), Channels: []int64{1}},
			{Name: "Production scans", Kind: monitor.Scan, Config: json.RawMessage(`{"cluster":"production","checks":["failed","late","coverage"]}`)},
		} {
			item.Enabled, item.Owner = true, "admin"
			if _, err := monitor.Save(tx, item, "admin"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// exampleRules has a rule in each state, and one that fits no object.
func (console *console) exampleRules(t testing.TB) {
	t.Helper()
	if err := console.database.Write(t.Context(), func(tx *store.Tx) error {
		for _, item := range []struct{ id, title, severity, match, expression, message, state string }{
			{"ORG-101", "Images come from our registry", "high", "kinds: [Deployment]", `object.containers.all(c, c.image.startsWith("registry.example.com/"))`, "", store.RuleOn},
			{"ORG-102", "Workloads must set a memory limit", "medium", "kinds: [Deployment]\n  namespaces: [checkout, payments]", "object.containers.all(c, has(c.resources.limits.memory))", `"A container of " + object.name + " has no memory limit."`, store.RuleOn},
			{"ORG-103", "Namespaces need a team", "low", "kinds: [Namespace]", `"team" in object.labels`, `object.name + " has no label team."`, store.RuleMonitoring},
			{"ORG-104", "CronJobs forbid parallel runs", "low", "kinds: [CronJob]", `size(object.containers) > 0`, "", store.RuleMonitoring},
			{"ORG-105", "Services stay inside the cluster", "critical", "kinds: [Service]", `object.type != "LoadBalancer"`, `object.name + " has an external load balancer."`, ""},
		} {
			message := ""
			if item.message != "" {
				message = "message: '" + item.message + "'\n"
			}
			text := "id: " + item.id + "\ntitle: " + item.title + "\nseverity: " + item.severity + "\nmatch:\n  " + item.match + "\nexpression: |\n  " + item.expression + "\n" + message + "remediation: Ask the platform team in the channel for changes.\n"
			program, err := custom.Parse([]byte(text))
			if err != nil {
				return err
			}
			if err := tx.AddRule(item.id, store.RuleVersion{Digest: program.Digest(), Definition: text, Note: "First version", Author: "admin"}); err != nil {
				return err
			}
			if item.state != "" {
				if err := tx.SetRuleState(item.id, item.state, 1); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// deliver ends all messages. The newest one has a problem.
func (console *console) deliver(t testing.TB) {
	t.Helper()
	items, err := console.database.Notifications(t.Context(), store.NotificationFilter{Status: store.NotificationQueued, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if err := console.database.Write(t.Context(), func(tx *store.Tx) error {
		for index, item := range items {
			problem := ""
			if index == 0 {
				problem = "the target answered 404 Not Found"
			}
			if err := tx.EndAttempt(item.ID, problem, time.Time{}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
