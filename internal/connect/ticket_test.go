package connect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

type task struct {
	marker, title, body string
	done, deleted       bool
	comments            []string
}

// office plays the three systems with tickets. All of them share the tasks.
type office struct {
	tasks   []*task
	private bool
	// lose answers the next opening with an error, after the task was made.
	lose bool
}

func (office *office) opened(w http.ResponseWriter, item *task) bool {
	office.tasks = append(office.tasks, item)
	if office.lose {
		office.lose = false
		w.WriteHeader(http.StatusBadGateway)
		return false
	}
	w.WriteHeader(http.StatusCreated)
	return true
}

func respond(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }

func read(body string) map[string]any {
	var result map[string]any
	_ = json.Unmarshal([]byte(body), &result)
	return result
}

func (office *office) jira(w http.ResponseWriter, r request) {
	issue := func(index int) object {
		category, name := "new", "To Do"
		if office.tasks[index].done {
			category, name = "done", "Finished"
		}
		return object{"key": fmt.Sprintf("SEC-%d", index+1), "fields": object{"status": object{"name": name, "statusCategory": object{"key": category}}}}
	}
	path := strings.TrimPrefix(r.path, "/rest/api/3")
	switch {
	case path == "/project/SEC":
		respond(w, object{"issueTypes": []object{{"name": "Task"}}})
		return
	case path == "/search/jql":
		found := []object{}
		for index, task := range office.tasks {
			if strings.Contains(r.query["jql"][0], `project = "SEC" AND labels = "`+task.marker+`"`) && !task.deleted {
				found = append(found, issue(index))
			}
		}
		respond(w, object{"issues": found})
		return
	case path == "/issue" && r.method == http.MethodPost:
		fields := read(r.body)["fields"].(map[string]any)
		labels := fields["labels"].([]any)
		if fields["description"].(map[string]any)["type"] != "doc" || fields["project"].(map[string]any)["key"] != "SEC" || fields["issuetype"].(map[string]any)["name"] != "Task" || labels[0] != ticketLabel {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if office.opened(w, &task{marker: labels[1].(string), title: fields["summary"].(string), body: string(encode(fields["description"]))}) {
			respond(w, object{"id": "1", "key": fmt.Sprintf("SEC-%d", len(office.tasks))})
		}
		return
	}
	var number int
	var rest string
	_, _ = fmt.Sscanf(path, "/issue/SEC-%d%s", &number, &rest)
	if number == 0 || number > len(office.tasks) || office.tasks[number-1].deleted {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	task := office.tasks[number-1]
	switch {
	case rest == "/comment":
		task.comments = append(task.comments, string(encode(read(r.body)["body"])))
	case rest == "/transitions" && r.method == http.MethodGet:
		respond(w, object{"transitions": []object{{"id": "11", "to": object{"statusCategory": object{"key": "indeterminate"}}}, {"id": "31", "to": object{"statusCategory": object{"key": "done"}}}}})
	case rest == "/transitions":
		task.done = read(r.body)["transition"].(map[string]any)["id"] == "31"
		w.WriteHeader(http.StatusNoContent)
	default:
		respond(w, issue(number-1))
	}
}

func (office *office) serviceNow(w http.ResponseWriter, r request) {
	record := func(index int) object {
		state := object{"value": "1", "display_value": "New"}
		if office.tasks[index].done {
			state = object{"value": "6", "display_value": "Resolved"}
		}
		return object{"sys_id": object{"value": fmt.Sprintf("id%d", index)}, "number": object{"value": fmt.Sprintf("INC%d", index+1)}, "state": state, "active": object{"value": "true"}}
	}
	path := strings.TrimPrefix(r.path, "/api/now/table/incident")
	switch {
	case r.method == http.MethodGet && r.query["sysparm_query"] == nil:
		respond(w, object{"result": []object{}})
	case r.method == http.MethodGet:
		found := []object{}
		for index, task := range office.tasks {
			if strings.HasPrefix(r.query["sysparm_query"][0], "correlation_id="+task.marker+"^") && !task.deleted {
				found = append(found, record(index))
			}
		}
		respond(w, object{"result": found})
	case r.method == http.MethodPost && path == "":
		body := read(r.body)
		if office.opened(w, &task{marker: body["correlation_id"].(string), title: body["short_description"].(string), body: body["description"].(string)}) {
			respond(w, object{"result": record(len(office.tasks) - 1)})
		}
	case r.method == http.MethodPatch:
		var number int
		_, _ = fmt.Sscanf(path, "/id%d", &number)
		body := read(r.body)
		if note, found := body["work_notes"].(string); found {
			office.tasks[number].comments = append(office.tasks[number].comments, note)
		} else {
			office.tasks[number].done = body["state"] == "6" && body["close_code"] == "Solution provided" && body["close_notes"] != ""
		}
		respond(w, object{"result": object{}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (office *office) gitHub(w http.ResponseWriter, r request) {
	issue := func(index int) object {
		return object{"number": index + 1, "html_url": fmt.Sprintf("https://github.example.com/acme/ops/issues/%d", index+1), "state": map[bool]string{true: "closed", false: "open"}[office.tasks[index].done], "body": office.tasks[index].body}
	}
	path := strings.TrimPrefix(r.path, "/repos/acme/ops")
	switch {
	case path == "":
		respond(w, object{"private": office.private, "has_issues": true, "permissions": object{"push": true}})
		return
	case path == "/issues" && r.method == http.MethodGet:
		found := []object{}
		for index, task := range office.tasks {
			if !task.deleted && r.query["state"][0] == "all" && r.query["labels"][0] == ticketLabel {
				found = append(found, issue(index))
			}
		}
		respond(w, found)
		return
	case path == "/issues":
		body := read(r.body)
		text := body["body"].(string)
		_, marker, _ := strings.Cut(text, "<!-- ")
		if office.opened(w, &task{marker: strings.TrimSuffix(marker, " -->"), title: body["title"].(string), body: text}) {
			respond(w, issue(len(office.tasks)-1))
		}
		return
	}
	var number int
	_, _ = fmt.Sscanf(path, "/issues/%d", &number)
	if number == 0 || number > len(office.tasks) || office.tasks[number-1].deleted {
		w.WriteHeader(http.StatusGone)
		return
	}
	task := office.tasks[number-1]
	switch {
	case strings.HasSuffix(path, "/comments"):
		task.comments = append(task.comments, read(r.body)["body"].(string))
		w.WriteHeader(http.StatusCreated)
	case r.method == http.MethodPatch:
		body := read(r.body)
		task.done = body["state"] == "closed" && body["state_reason"] == "completed"
		respond(w, issue(number-1))
	default:
		respond(w, issue(number-1))
	}
}

func (world *world) tickets(id int64) []store.Ticket {
	world.Helper()
	items, err := world.Store.Tickets(world.Context(), store.TicketFilter{Connection: id})
	if err != nil {
		world.Fatal(err)
	}
	return items
}

func (world *world) finding(name string) store.Finding {
	world.Helper()
	selected, err := ParseQuery("name:" + name)
	if err != nil {
		world.Fatal(err)
	}
	items, _, err := world.Store.Findings(world.Context(), store.FindingQuery{Query: selected, Access: store.Everything, Now: world.now}, store.Page{Sort: "risk"})
	if err != nil || len(items) != 1 {
		world.Fatalf("%d findings of %s, %v", len(items), name, err)
	}
	return items[0]
}

func desks(office *office) map[string]struct {
	normal func(http.ResponseWriter, request)
	config Config
	auth   string
} {
	user := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot@example.com:"+token))
	return map[string]struct {
		normal func(http.ResponseWriter, request)
		config Config
		auth   string
	}{
		Jira:       {office.jira, Config{Username: "bot@example.com", Project: "SEC"}, user},
		ServiceNow: {office.serviceNow, Config{Username: "bot@example.com"}, user},
		GitHub:     {office.gitHub, Config{Repository: "acme/ops"}, "Bearer " + token},
	}
}

func TestTicketLife(t *testing.T) {
	office := &office{private: true}
	for kind, desk := range desks(office) {
		t.Run(kind, func(t *testing.T) {
			office.tasks, office.lose = nil, false
			world := newWorld(t, desk.normal)
			desk.config.Automatic, desk.config.Close = true, true
			world.scan("prod", problem("shop/old", domain.SeverityCritical))
			id := world.add(kind, "severity:>=high", desk.config)
			world.scan("prod", problem("shop/old", domain.SeverityCritical))
			world.scan("other", problem("first/scan", domain.SeverityCritical))
			world.run()
			if len(office.tasks) != 0 {
				t.Fatalf("a first scan opened tickets: %+v", office.tasks[0])
			}
			trial, err := world.Try(t.Context(), world.connection(id))
			if err != nil || trial.Problem != "" || trial.Status != http.StatusOK || len(office.tasks) != 0 {
				t.Fatalf("trial %+v, %v", trial, err)
			}

			// The answer to the first attempt gets lost, after the ticket was opened.
			office.lose = true
			all := []domain.Finding{problem("shop/old", domain.SeverityCritical), problem("app/web", domain.SeverityHigh), problem("app/api", domain.SeverityCritical), problem("app/small", domain.SeverityLow)}
			world.scan("prod", all...)
			world.run()
			if item := world.connection(id); len(office.tasks) != 1 || item.Attempts != 1 || !strings.Contains(item.Problem, "502") {
				t.Fatalf("%d tickets, %+v", len(office.tasks), item)
			}
			world.now = world.now.Add(time.Minute)
			world.run()
			world.scan("prod", all...)
			world.run()
			tickets := world.tickets(id)
			if len(office.tasks) != 1 || len(tickets) != 1 || tickets[0].State != store.TicketOpen || tickets[0].Findings != 3 || tickets[0].URL == "" || tickets[0].Ref == "" {
				t.Fatalf("%d tickets there, here %+v", len(office.tasks), tickets)
			}
			task := office.tasks[0]
			if task.marker != Marker("cause\x00"+causeOf(world.finding("web"))) || !strings.Contains(task.title, "[") || !strings.Contains(task.body, "app/api") || !strings.Contains(task.body, "Fix it") || strings.Contains(task.body, "hidden-value") {
				t.Errorf("ticket %+v", task)
			}
			for _, request := range world.system.got() {
				if request.headers.Get("Authorization") != desk.auth {
					t.Fatalf("%s has the authorization %q", request.path, request.headers.Get("Authorization"))
				}
			}

			// Closing the ticket does not resolve the findings.
			task.done = true
			world.now = world.now.Add(lookEvery + time.Second)
			world.run()
			finding := world.finding("web")
			if finding.Status != store.StatusDone || finding.State != store.StateOpen || world.tickets(id)[0].State != store.TicketDone {
				t.Fatalf("after closing: %s, %s, %+v", finding.Status, finding.State, world.tickets(id)[0])
			}
			events, err := world.Store.FindingEvents(t.Context(), finding.ID)
			if err != nil || !slices.ContainsFunc(events, func(event store.FindingEvent) bool {
				return event.Type == "status" && strings.Contains(event.Actor, tickets[0].Ref)
			}) {
				t.Errorf("the history does not name the ticket: %+v, %v", events, err)
			}
			world.scan("prod", all...)
			world.run()
			if len(task.comments) != 1 || !strings.Contains(task.comments[0], "still finds") || len(office.tasks) != 1 {
				t.Fatalf("after another scan: %q, %d tickets", task.comments, len(office.tasks))
			}
			world.scan("prod", all...)
			world.now = world.now.Add(lookEvery + time.Second)
			world.run()
			if len(task.comments) != 1 {
				t.Errorf("the comment came again: %q", task.comments)
			}

			// A fix writes a comment and closes the ticket. A return writes another one.
			task.done = false
			world.now = world.now.Add(lookEvery + time.Second)
			world.run()
			world.scan("prod", all[0])
			world.run()
			if len(task.comments) != 2 || !strings.Contains(task.comments[1], "no longer finds") || !task.done || world.tickets(id)[0].State != store.TicketDone {
				t.Fatalf("after the fix: %q, %v, %+v", task.comments, task.done, world.tickets(id)[0])
			}
			world.scan("prod", all...)
			world.run()
			if len(task.comments) != 3 || len(office.tasks) != 1 {
				t.Errorf("after the return: %q", task.comments)
			}

			// A person can replace a ticket that was deleted.
			task.deleted = true
			world.now = world.now.Add(lookEvery + time.Second)
			world.run()
			if tickets = world.tickets(id); tickets[0].State != store.TicketGone {
				t.Fatalf("after deleting: %+v", tickets[0])
			}
			connection, finding := world.connection(id), world.finding("web")
			world.write(func(tx *store.Tx) error {
				_, err := world.Want(tx, connection, desk.config, finding, store.Everything, "dana")
				return err
			})
			world.run()
			if tickets = world.tickets(id); len(tickets) != 1 || tickets[0].State != store.TicketOpen || len(office.tasks) != 2 {
				t.Errorf("after a new wish: %+v", tickets)
			}
		})
	}
}

func causeOf(finding store.Finding) string {
	key, _ := work.Cause(finding)
	return key
}

// One ticket that the target refuses does not hold up the others, and a day has
// a limit of new tickets.
func TestTicketLimitAndRefusal(t *testing.T) {
	office := &office{private: true}
	desk := desks(office)[Jira]
	world := newWorld(t, desk.normal)
	desk.config.Automatic, desk.config.Each, desk.config.Limit = true, PerFinding, 3
	id := world.add(Jira, "", desk.config)
	world.scan("prod")
	var findings []domain.Finding
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		findings = append(findings, problem("shop/"+name, domain.SeverityHigh))
	}
	world.system.reply(func(w http.ResponseWriter, r request) bool {
		if r.method == http.MethodPost && strings.Contains(r.body, "shop/b") {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"errorMessages":[],"errors":{"summary":"is too bad"}}`)
			return true
		}
		return false
	})
	world.scan("prod", findings...)
	world.run()
	refused := 0
	for _, ticket := range world.tickets(id) {
		if strings.Contains(ticket.Problem, "is too bad") {
			refused++
		}
	}
	if item := world.connection(id); len(office.tasks) != 3 || refused != 1 || item.Attempts != 0 {
		t.Fatalf("%d tickets, %d refused, %+v", len(office.tasks), refused, item)
	}
	world.now = world.now.Add(23 * time.Hour)
	world.run()
	if len(office.tasks) != 3 {
		t.Errorf("the limit does not hold: %d tickets", len(office.tasks))
	}
	world.now = world.now.Add(2 * time.Hour)
	world.run()
	if len(office.tasks) != 4 {
		t.Errorf("the next day opens nothing: %d tickets", len(office.tasks))
	}
	// What is fixed before anybody opened a ticket needs none.
	world.scan("prod")
	world.run()
	for _, ticket := range world.tickets(id) {
		if ticket.State == store.TicketWaiting {
			t.Errorf("%s still waits", ticket.Title)
		}
	}
}

// An issue in a public repository would tell everyone about the weak points.
func TestPublicRepositoryIsRefused(t *testing.T) {
	office := &office{}
	desk := desks(office)[GitHub]
	world := newWorld(t, desk.normal)
	desk.config.Automatic = true
	id := world.add(GitHub, "", desk.config)
	world.scan("prod")
	world.scan("prod", problem("shop/a", domain.SeverityHigh))
	world.run()
	if item := world.connection(id); len(office.tasks) != 0 || !strings.Contains(item.Problem, "public") {
		t.Errorf("%d issues, %+v", len(office.tasks), item)
	}
}

// Names from a cluster cannot mention people or add markup to an issue.
func TestNamesAreNoMarkup(t *testing.T) {
	text := markdown([]block{{text: "a\n@octocat [x](https://evil.example.com) <img src=x> #1 `code`", items: []item{{"![x](y)", "https://kubehunt.example.com/"}}}})
	for _, bad := range []string{"@octocat", "[x](", "<img", " #1", "https://evil", " `code`", "- ![", "[!["} {
		if strings.Contains(text, bad) {
			t.Errorf("%q passes: %s", bad, text)
		}
	}
	if text := plain([]block{{text: "[code]<b>x</b>[/code]"}}); strings.Contains(text, "[code]") || strings.Contains(text, "[/code]") {
		t.Errorf("ServiceNow would read markup: %s", text)
	}
}
