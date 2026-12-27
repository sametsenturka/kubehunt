package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/notify"
)

const (
	ticketLabel = "kubehunt"
	// issuePages limits the search for an issue of GitHub that is already open.
	issuePages    = 10
	issuesPerPage = 100
)

// remote is a ticket in the words of the other system.
type remote struct {
	ref, url, status string
	done             bool
}

// draft is what a new ticket says.
type draft struct {
	marker, title, severity string
	text                    []block
}

// errNoTicket means that the other system has no ticket like this.
var errNoTicket = errors.New("the ticket does not exist")

// desk is a system with tickets. The marker names a ticket in every call, and
// never changes, so an attempt whose answer got lost opens no second ticket.
type desk interface {
	// check looks at the settings without opening a ticket.
	check(ctx context.Context) (int, error)
	find(ctx context.Context, marker string) (remote, error)
	open(ctx context.Context, draft draft) (remote, error)
	look(ctx context.Context, ref, marker string) (remote, error)
	comment(ctx context.Context, ref, marker string, text []block) error
	close(ctx context.Context, ref, marker string) error
}

// caller sends JSON to one system.
type caller struct {
	service *Service
	config  Config
	secret  string
	headers map[string]string
}

func (caller caller) call(ctx context.Context, method, path string, body, result any) (int, error) {
	var data []byte
	if body != nil {
		data = encode(body)
	}
	answer, err := caller.service.request(ctx, method, caller.config.URL+path, data, caller.headers, caller.secret)
	if err != nil {
		return answer.Status, err
	}
	if result != nil && json.Unmarshal(answer.Body, result) != nil {
		return answer.Status, errors.New("the target gave an answer that KubeHunt cannot read")
	}
	return answer.Status, nil
}

func missing(err error) error {
	var refused *notify.StatusError
	if errors.As(err, &refused) && (refused.Status == http.StatusNotFound || refused.Status == http.StatusGone) {
		return errNoTicket
	}
	return err
}

func (service *Service) desk(kind string, config Config) (desk, error) {
	secret, err := service.Sender.Secrets.Read(config.Secret)
	if err != nil {
		return nil, fmt.Errorf("cannot read the secret: %w", err)
	}
	caller := caller{service, config, secret, map[string]string{"Accept": "application/json"}}
	switch kind {
	case Jira:
		caller.headers["Authorization"] = basic(config.Username, secret)
		return jira{caller}, nil
	case ServiceNow:
		caller.headers["Authorization"] = basic(config.Username, secret)
		return serviceNow{caller}, nil
	case GitHub:
		caller.headers = map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "Authorization": "Bearer " + secret}
		return gitHub{caller}, nil
	}
	return nil, fmt.Errorf("%s has no tickets", kind)
}

type jira struct{ caller }

type jiraIssue struct {
	Key    string
	Fields struct {
		Status struct {
			Name     string
			Category struct{ Key string } `json:"statusCategory"`
		}
	}
}

func (jira jira) remote(issue jiraIssue) remote {
	return remote{ref: issue.Key, url: jira.config.URL + "/browse/" + issue.Key, status: issue.Fields.Status.Name, done: issue.Fields.Status.Category.Key == "done"}
}

func (jira jira) check(ctx context.Context) (int, error) {
	var project struct {
		Types []struct{ Name string } `json:"issueTypes"`
	}
	status, err := jira.call(ctx, http.MethodGet, "/rest/api/3/project/"+jira.config.Project, nil, &project)
	if err == nil && !slices.ContainsFunc(project.Types, func(kind struct{ Name string }) bool { return strings.EqualFold(kind.Name, jira.config.IssueType) }) {
		err = fmt.Errorf("the project has no issue type %q", jira.config.IssueType)
	}
	return status, err
}

func (jira jira) find(ctx context.Context, marker string) (remote, error) {
	var found struct{ Issues []jiraIssue }
	query := url.Values{"jql": {`project = "` + jira.config.Project + `" AND labels = "` + marker + `" ORDER BY created ASC`}, "fields": {"status"}, "maxResults": {"1"}}
	if _, err := jira.call(ctx, http.MethodGet, "/rest/api/3/search/jql?"+query.Encode(), nil, &found); err != nil {
		return remote{}, err
	}
	if len(found.Issues) == 0 {
		return remote{}, errNoTicket
	}
	return jira.remote(found.Issues[0]), nil
}

func (jira jira) open(ctx context.Context, draft draft) (remote, error) {
	var issue jiraIssue
	fields := object{"project": object{"key": jira.config.Project}, "issuetype": object{"name": jira.config.IssueType}, "summary": draft.title, "description": adf(draft.text), "labels": []string{ticketLabel, draft.marker}}
	if _, err := jira.call(ctx, http.MethodPost, "/rest/api/3/issue", object{"fields": fields}, &issue); err != nil {
		return remote{}, err
	}
	if issue.Key == "" {
		return remote{}, errors.New("the target gave no key for the new ticket")
	}
	return jira.remote(issue), nil
}

func (jira jira) path(ref string) string { return "/rest/api/3/issue/" + url.PathEscape(ref) }

func (jira jira) look(ctx context.Context, ref, _ string) (remote, error) {
	var issue jiraIssue
	_, err := jira.call(ctx, http.MethodGet, jira.path(ref)+"?fields=status", nil, &issue)
	return jira.remote(issue), missing(err)
}

func (jira jira) comment(ctx context.Context, ref, _ string, text []block) error {
	_, err := jira.call(ctx, http.MethodPost, jira.path(ref)+"/comment", object{"body": adf(text)}, nil)
	return missing(err)
}

func (jira jira) close(ctx context.Context, ref, _ string) error {
	var answer struct {
		Transitions []struct {
			ID string
			To struct {
				Category struct{ Key string } `json:"statusCategory"`
			}
		}
	}
	if _, err := jira.call(ctx, http.MethodGet, jira.path(ref)+"/transitions", nil, &answer); err != nil {
		return missing(err)
	}
	for _, step := range answer.Transitions {
		if step.To.Category.Key == "done" {
			_, err := jira.call(ctx, http.MethodPost, jira.path(ref)+"/transitions", object{"transition": object{"id": step.ID}}, nil)
			return err
		}
	}
	return &notify.StatusError{Status: http.StatusConflict, Detail: "the workflow has no step from here to a finished status"}
}

type serviceNow struct{ caller }

type nowField struct {
	Value   string
	Display string `json:"display_value"`
}

type nowRecord struct {
	ID     nowField `json:"sys_id"`
	Number nowField
	State  nowField
	Active nowField
}

func (now serviceNow) table() string { return "/api/now/table/" + now.config.Table }

func (now serviceNow) remote(record nowRecord) remote {
	done := record.Active.Value == "false" || now.config.Table == incidents && slices.Contains([]string{"6", "7", "8"}, record.State.Value)
	return remote{ref: record.Number.Value, url: now.config.URL + "/nav_to.do?" + url.Values{"uri": {now.config.Table + ".do?sys_id=" + record.ID.Value}}.Encode(), status: record.State.Display, done: done}
}

const nowFields = "sys_id,number,state,active"

func (now serviceNow) check(ctx context.Context) (int, error) {
	return now.call(ctx, http.MethodGet, now.table()+"?sysparm_limit=1&sysparm_fields=sys_id", nil, &struct{ Result []json.RawMessage }{})
}

func (now serviceNow) record(ctx context.Context, marker string) (nowRecord, error) {
	var answer struct{ Result []nowRecord }
	query := url.Values{"sysparm_query": {"correlation_id=" + marker + "^ORDERBYsys_created_on"}, "sysparm_limit": {"1"}, "sysparm_fields": {nowFields}, "sysparm_display_value": {"all"}}
	if _, err := now.call(ctx, http.MethodGet, now.table()+"?"+query.Encode(), nil, &answer); err != nil {
		return nowRecord{}, err
	}
	if len(answer.Result) == 0 {
		return nowRecord{}, errNoTicket
	}
	return answer.Result[0], nil
}

func (now serviceNow) find(ctx context.Context, marker string) (remote, error) {
	record, err := now.record(ctx, marker)
	return now.remote(record), err
}

func (now serviceNow) open(ctx context.Context, draft draft) (remote, error) {
	var answer struct{ Result nowRecord }
	urgency := urgent(draft.severity)
	body := object{"short_description": shorten(draft.title, 160), "description": plain(draft.text), "correlation_id": draft.marker, "correlation_display": "KubeHunt", "urgency": urgency, "impact": urgency}
	if _, err := now.call(ctx, http.MethodPost, now.table()+"?sysparm_display_value=all&sysparm_fields="+nowFields, body, &answer); err != nil {
		return remote{}, err
	}
	if answer.Result.ID.Value == "" {
		return remote{}, errors.New("the target gave no ID for the new ticket")
	}
	return now.remote(answer.Result), nil
}

func (now serviceNow) look(ctx context.Context, _, marker string) (remote, error) {
	return now.find(ctx, marker)
}

func (now serviceNow) patch(ctx context.Context, marker string, change object) error {
	record, err := now.record(ctx, marker)
	if err != nil {
		return err
	}
	_, err = now.call(ctx, http.MethodPatch, now.table()+"/"+url.PathEscape(record.ID.Value)+"?sysparm_fields=sys_id", change, nil)
	return missing(err)
}

func (now serviceNow) comment(ctx context.Context, _, marker string, text []block) error {
	return now.patch(ctx, marker, object{"work_notes": plain(text)})
}

func (now serviceNow) close(ctx context.Context, _, marker string) error {
	return now.patch(ctx, marker, object{"state": "6", "close_code": now.config.CloseCode, "close_notes": "KubeHunt no longer finds the problem."})
}

type gitHub struct{ caller }

type gitHubIssue struct {
	Number int
	URL    string `json:"html_url"`
	State  string
	Body   string
	Pull   json.RawMessage `json:"pull_request"`
}

func (hub gitHub) remote(issue gitHubIssue) remote {
	return remote{ref: "#" + strconv.Itoa(issue.Number), url: issue.URL, status: issue.State, done: issue.State == "closed"}
}

func (hub gitHub) repository() string { return "/repos/" + hub.config.Repository }

func hidden(marker string) string { return "<!-- " + marker + " -->" }

// check also protects the findings: an issue of a public repository tells
// everyone where the cluster is weak.
func (hub gitHub) check(ctx context.Context) (int, error) {
	var answer struct {
		Private     *bool
		Issues      bool `json:"has_issues"`
		Permissions struct{ Push, Triage bool }
	}
	status, err := hub.call(ctx, http.MethodGet, hub.repository(), nil, &answer)
	switch {
	case err != nil:
	case answer.Private == nil || !*answer.Private:
		err = errors.New("the repository is public, so everyone could read the findings. Use a private one")
	case !answer.Issues:
		err = errors.New("the repository has no issues. Turn them on in its settings")
	case !answer.Permissions.Push && !answer.Permissions.Triage:
		err = errors.New("the account of the token cannot set labels in the repository, and KubeHunt needs them to find its issues")
	}
	return status, err
}

func (hub gitHub) find(ctx context.Context, marker string) (remote, error) {
	for page := 1; page <= issuePages; page++ {
		var issues []gitHubIssue
		if _, err := hub.call(ctx, http.MethodGet, fmt.Sprintf("%s/issues?labels=%s&state=all&per_page=%d&page=%d", hub.repository(), ticketLabel, issuesPerPage, page), nil, &issues); err != nil {
			return remote{}, err
		}
		for _, issue := range issues {
			if issue.Pull == nil && strings.Contains(issue.Body, hidden(marker)) {
				return hub.remote(issue), nil
			}
		}
		if len(issues) < issuesPerPage {
			break
		}
	}
	return remote{}, errNoTicket
}

func (hub gitHub) open(ctx context.Context, draft draft) (remote, error) {
	if _, err := hub.check(ctx); err != nil { // The repository can become public later.
		return remote{}, err
	}
	var issue gitHubIssue
	if _, err := hub.call(ctx, http.MethodPost, hub.repository()+"/issues", object{"title": draft.title, "body": markdown(draft.text) + "\n\n" + hidden(draft.marker), "labels": []string{ticketLabel}}, &issue); err != nil {
		return remote{}, err
	}
	if issue.Number == 0 {
		return remote{}, errors.New("the target gave no number for the new ticket")
	}
	return hub.remote(issue), nil
}

func (hub gitHub) issue(ref string) string {
	return hub.repository() + "/issues/" + url.PathEscape(strings.TrimPrefix(ref, "#"))
}

func (hub gitHub) look(ctx context.Context, ref, _ string) (remote, error) {
	var issue gitHubIssue
	_, err := hub.call(ctx, http.MethodGet, hub.issue(ref), nil, &issue)
	return hub.remote(issue), missing(err)
}

func (hub gitHub) comment(ctx context.Context, ref, _ string, text []block) error {
	_, err := hub.call(ctx, http.MethodPost, hub.issue(ref)+"/comments", object{"body": markdown(text)}, nil)
	return missing(err)
}

func (hub gitHub) close(ctx context.Context, ref, _ string) error {
	_, err := hub.call(ctx, http.MethodPatch, hub.issue(ref), object{"state": "closed", "state_reason": "completed"}, nil)
	return missing(err)
}
