package web

import (
	"bytes"
	"cmp"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// page is the heading of a screen and the template of its content.
type page struct {
	// name is the template of the content, and marks the link in the menu.
	name, title, description string
	// menu names the link if it differs from name.
	menu string
}

// pageData is what the frame around every screen needs.
type pageData struct {
	Page        string
	Path        string
	Return      string
	Title       string
	Description string
	Navigation  []navigationGroup
	Content     any
	CSRFToken   string
	Done        string
	Undo        *undoView
	RequestID   string

	Person   string
	Role     string
	Accounts bool
	can      map[auth.Permission]bool

	Clusters    []clusterLink
	AllClusters bool
	ClusterName string
	// Namespaces is the scope of the last scan, and Scope what the person sees.
	Namespaces string
	Scope      string
	CanScan    bool
	Scanning   bool
	StartedAt  time.Time
	LastScan   time.Time
	NextScan   time.Time
	Stale      bool
	Failures   int
	Error      string
	Result     bool
	Gaps       []domain.CollectionGap
	Notices    []store.SystemEvent

	ScanRevision      uint64
	PathVerifications map[int]verificationView
	Verifying         bool
	AIRevision        uint64
	Verifications     map[int]verificationView
	AttackPaths       []attackPathView
	AttackPathCount   int
	AIAnalyzing       bool
	AIPaths           []ai.AttackPath
	AIPathCount       int
	AIError           string
	TerminalOutput    string
}

// Can lets a template hide what the person cannot do. The server checks again.
func (data pageData) Can(permission string) bool { return data.can[auth.Permission(permission)] }

type clusterLink struct {
	Name, URL string
	Active    bool
}

type navigationGroup struct {
	Name  string
	Links []navigationLink
}

type navigationLink struct {
	Label, URL, Icon string
	Active           bool
	Count            int
}

// doneMessages are the confirmations that a redirect can ask for. The address
// carries only the name, so a link cannot put words into the console.
var doneMessages = map[string]string{
	"saved": "Saved.", "deleted": "Deleted.", "copied": "Copied. This dashboard is now yours to change.", "restored": "The older version is back as the newest one.",
	"scan": "The scan has started.", "sessions": "The person is signed out everywhere.", "password": "The new password is set.", "revoked": "The key no longer works.",
	"paused": "The schedule is paused.", "resumed": "The schedule is on again.", "expected": "The day is marked as expected.", "added": "The widget is on your dashboard.",
	"changed": "Changed.", "making": "KubeHunt makes the report now. Reload this page in a moment.", "undone": "The change is undone.", "undone_partly": "The change is undone, except for findings that someone changed again.", "ordered": "The new order applies now.",
	"tested": "The test is on its way. The list below shows whether it arrived.", "queued": "The message is in the queue again.",
	"rule_on": "The rule is on. The next scan of each cluster uses it.", "rule_monitoring": "The next scan of each cluster runs the rule. Its results count nowhere.", "rule_off": "The rule is off, and its findings are closed.", "rules_imported": "The rules are here. None of them was turned on.",
	"connected": "Saved. The connection is off until you turn it on.", "connection_on": "The connection is on. It gets everything that changes from now on.", "connection_off": "The connection is off. What changes now is not sent later.", "retried": "KubeHunt tries again now.", "ticket": "The ticket is on its way. Reload the page in a moment to see its number.",
	"labels": "Saved. The next scan of each cluster uses the new names.", "owners": "The owners are decided again.",
	"case": "The case is open.", "case_added": "The findings are in the case.", "moved": "The status is changed.", "noted": "The note is saved.", "planned": "The tasks of the plan are in the case.",
}

type menuItem struct {
	name, label, path string
	permission        auth.Permission
	// whole pages show data that cannot be limited to a namespace.
	whole bool
}

var menu = []struct {
	name  string
	items []menuItem
}{
	{"General", []menuItem{{name: "overview", label: "Overview", path: "/"}, {name: "dashboards", label: "Dashboards", path: "/dashboards"}}},
	{"Investigate", []menuItem{{name: "inbox", label: "Inbox", path: "/inbox"}, {name: "signals", label: "Signals", path: signalsPath, whole: true}, {name: "findings", label: "Findings", path: "/findings"}, {name: "cases", label: "Cases", path: "/cases"}, {name: "assistant", label: "Assistant", path: investigationsPath, permission: auth.Triage}, {name: "paths", label: "Attack paths", path: "/attack-paths"}, {name: "attack", label: "ATT&CK map", path: "/attack"}, {name: "changes", label: "Changes", path: "/changes"}, {name: "network", label: "Network map", path: "/network"}, {name: "insights", label: "Unusual settings", path: "/insights"}}},
	{"Assets", []menuItem{{name: "catalog", label: "All assets", path: "/catalog"}, {name: "teams", label: "Teams", path: "/teams"}, {name: "asset-risk", label: "Asset risk", path: "/asset-risk"}, {name: "vulnerabilities", label: "Images and packages", path: "/vulnerabilities"}, {name: "code", label: "Code security", path: "/code", whole: true}, {name: "inventory", label: "Inventory", path: "/inventory", whole: true}}},
	{"Manage", []menuItem{{name: "compliance", label: "Compliance", path: "/compliance", whole: true}, {name: "rules", label: "Rules", path: rulesPath, whole: true}, {name: "targets", label: "Targets", path: "/targets"}, {name: "automation", label: "Automation", path: "/automation", permission: auth.Configure}, {name: "monitors", label: "Monitors", path: "/monitors", whole: true}, {name: "reports", label: "Reports", path: "/reports", permission: auth.Report}, {name: "coverage", label: "Coverage", path: "/coverage"}, {name: "scans", label: "Scans", path: "/scans", whole: true}, {name: "workflows", label: "AI workflows", path: "/workflows", permission: auth.Scan, whole: true}, {name: "terminal", label: "Terminal output", path: "/terminal", whole: true}}},
	{"Settings", []menuItem{{name: "schedules", label: "Schedules", path: "/settings/scans", permission: auth.Administer}, {name: "channels", label: "Channels", path: "/settings/channels", permission: auth.Administer}, {name: "integrations", label: "Connections", path: connectionsPath, permission: auth.Administer}, {name: "assistant-settings", label: "Assistant", path: assistantPath, permission: auth.Administer}, {name: "frameworks", label: "Frameworks", path: "/settings/frameworks", permission: auth.Administer}, {name: "ownership", label: "Ownership", path: "/settings/ownership", permission: auth.Administer}, {name: "delivery", label: "Report delivery", path: "/settings/reports", permission: auth.Administer}, {name: "users", label: "Users and teams", path: "/settings/users", permission: auth.Administer}, {name: "keys", label: "API keys", path: "/settings/keys"}, {name: "audit", label: "Audit records", path: "/settings/audit", permission: auth.Audit}, {name: "retention", label: "Retention", path: "/settings/retention", permission: auth.Administer}}},
}

func (visit *visit) navigation(active string, counts map[string]int) []navigationGroup {
	var groups []navigationGroup
	for _, group := range menu {
		item := navigationGroup{Name: group.name}
		for _, link := range group.items {
			if !visit.who.Can(cmp.Or(link.permission, auth.View)) || link.whole && !visit.access().All {
				continue
			}
			item.Links = append(item.Links, navigationLink{Label: link.label, URL: link.path, Icon: link.name, Active: link.name == active, Count: counts[link.name]})
		}
		if len(item.Links) > 0 {
			groups = append(groups, item)
		}
	}
	return groups
}

// link adds the selected cluster to an address, so that a shared link shows the
// same data to the next person.
func (visit *visit) link(path string, pairs ...string) string {
	values := url.Values{}
	for index := 0; index+1 < len(pairs); index += 2 {
		values.Add(pairs[index], pairs[index+1])
	}
	if len(visit.cluster.options) > 1 {
		values.Set("cluster", visit.cluster.Key)
	}
	if len(values) == 0 {
		return path
	}
	return path + "?" + values.Encode()
}

// scopeText names the namespaces and teams that a person can see. It is empty for
// everything.
func scopeText(access store.Access) string {
	if access.All {
		return ""
	}
	var parts []string
	for _, grant := range access.Grants {
		parts = append(parts, strings.Join(append(slices.Clone(grant.Namespaces), grant.Teams...), ", "))
	}
	return strings.Join(parts, "; ")
}

// shell fills the frame around a screen.
func (visit *visit) shell(page page) pageData {
	data := pageData{Page: page.name, Path: visit.r.URL.Path, Title: page.title, Description: page.description, RequestID: visit.id, Done: doneMessages[visit.r.URL.Query().Get("done")], Accounts: visit.signIn != nil}
	back := visit.r.URL.Query()
	back.Del("done")
	back.Del("undo")
	data.Return = pageQuery{path: visit.r.URL.Path, values: back}.String()
	if visit.who == nil {
		return data
	}
	data.CSRFToken, data.Person, data.Role = visit.who.CSRF, visit.who.Actor.Name, capitalize(string(visit.who.Role()))
	data.Undo = visit.undo()
	data.can = map[auth.Permission]bool{}
	for _, permission := range auth.Grantable {
		data.can[permission] = visit.who.Can(permission)
	}
	access := visit.access()
	data.Scope = scopeText(access)
	if len(visit.cluster.options) > 1 {
		for _, item := range append([]option{{Key: allClusters, Name: "All clusters"}}, visit.cluster.options...) {
			values := visit.r.URL.Query()
			for _, name := range []string{"open", "page", "done", "undo", "after", "focus"} {
				values.Del(name)
			}
			values.Set("cluster", item.Key)
			data.Clusters = append(data.Clusters, clusterLink{Name: item.Name, URL: visit.r.URL.Path + "?" + values.Encode(), Active: item.Key == visit.cluster.Key})
		}
	}
	data.AllClusters, data.ClusterName = visit.cluster.All, visit.cluster.Name
	counts := map[string]int{}
	if open, err := visit.database.CountFindings(visit.ctx(), store.FindingQuery{Query: openFindings, Access: access, Cluster: visit.cluster.filter(), Now: visit.now}); err == nil {
		counts["findings"] = open
	}
	if access.All {
		if open, err := visit.database.CountSignals(visit.ctx(), store.SignalQuery{Query: openSignals, Cluster: visit.cluster.filter(), Now: visit.now}); err == nil {
			counts["signals"] = open
		}
	}
	schedules, _ := visit.database.Schedules(visit.ctx())
	if target := visit.cluster.target; target != nil {
		state := target.snapshot()
		data.fill(state, visit.console.health(target.name, state.CompletedAt, schedules))
		data.CanScan = data.can[auth.Scan]
	} else if scans, err := visit.lastScans(); err == nil {
		for _, scan := range scans {
			if data.LastScan.IsZero() || scan.EndedAt.Before(data.LastScan) {
				data.LastScan = scan.EndedAt
			}
		}
		data.Result = len(scans) > 0
	}
	for _, target := range visit.targets {
		data.Scanning = data.Scanning || visit.cluster.All && target.snapshot().Scanning
	}
	data.Navigation = visit.navigation(cmp.Or(page.menu, page.name), counts)
	return data
}

// fill adds the state of one cluster.
func (data *pageData) fill(state targetState, health health) {
	data.Scanning, data.Error, data.StartedAt = state.Scanning, state.LastError, state.StartedAt
	data.NextScan, data.Stale, data.Failures = health.Next, health.Stale, health.Failures
	data.Verifying, data.AIAnalyzing = state.Verifying, state.AIAnalyzing
	data.AIPaths, data.AIPathCount, data.AIError = state.AIPaths, len(state.AIPaths), state.AIError
	data.AIRevision, data.Verifications = state.AIRevision, state.Verifications
	data.ScanRevision, data.PathVerifications = state.ScanRevision, state.PathVerifications
	data.TerminalOutput = state.TerminalOutput
	if state.Result == nil {
		return
	}
	data.Result = true
	data.Gaps = state.Result.State.Gaps
	cluster := state.Result.State.Cluster
	data.LastScan = cluster.EndedAt
	if data.LastScan.IsZero() {
		data.LastScan = state.CompletedAt
	}
	if name := cmp.Or(cluster.Name, cluster.Context); name != "" {
		data.ClusterName = name
	}
	data.Namespaces = "All"
	if len(cluster.NamespaceScope) > 0 {
		data.Namespaces = strings.Join(cluster.NamespaceScope, ", ")
	}
}

// show renders a complete screen.
func (visit *visit) show(page page, content any) error {
	data := visit.shell(page)
	if content, ok := content.(interface{ setFrame(pageData) }); ok {
		content.setFrame(data)
	}
	data.Content = content
	visit.write(http.StatusOK, "index.html", data)
	return nil
}

// fragment renders a part of a screen for the page scripts.
func (visit *visit) fragment(name string, data any) error {
	visit.write(http.StatusOK, name, data)
	return nil
}

func mustParse(text string) query.Query {
	parsed, err := query.Parse(store.FindingSchema, text)
	if err != nil {
		panic(err)
	}
	return parsed
}

// openFindings is what a list shows until the person chooses something else.
var openFindings = mustParse("-state:resolved -muted:yes")

// findingsURL returns the list of open findings with the given field values.
func findingsURL(pairs ...string) string {
	selected := openFindings
	for index := 0; index+1 < len(pairs); index += 2 {
		selected = selected.Where(pairs[index], pairs[index+1])
	}
	return "/findings?" + url.Values{"q": {selected.String()}}.Encode()
}

func objectURL(resource domain.ResourceReference) string {
	return findingsURL("object", store.ObjectName(resource.Kind, resource.Namespace, resource.Name))
}

// moment shows a time in the zone of the console. The page script turns the
// text into a relative time and keeps the exact one as a hint.
func (console *console) moment(value time.Time) template.HTML {
	if value.IsZero() {
		return "Never"
	}
	local := value.In(console.zone)
	return template.HTML(fmt.Sprintf(`<time datetime="%s" title="%s">%s</time>`, value.UTC().Format(time.RFC3339), local.Format("Mon 2 Jan 2006 15:04:05 MST"), local.Format("2 Jan 2006 15:04")))
}

func duration(value time.Duration) string {
	switch {
	case value <= 0:
		return "–"
	case value < time.Second:
		return strconv.FormatInt(value.Milliseconds(), 10) + " ms"
	case value < 2*time.Minute:
		return strconv.FormatFloat(value.Seconds(), 'f', 1, 64) + " s"
	}
	return value.Round(time.Second).String()
}

// lasted rounds a time so that a person can read it at once.
func lasted(value time.Duration) string {
	switch {
	case value < time.Minute:
		return "Less than a minute"
	case value < time.Hour:
		return plural(int(value.Minutes()), "minute")
	case value < 48*time.Hour:
		return plural(int(value.Hours()), "hour")
	}
	return plural(int(value.Hours()/24), "day")
}

func plural(count int, word string) string {
	if count == 1 {
		return "1 " + word
	}
	return chart.Exact(float64(count)) + " " + word + "s"
}

type roleForm struct {
	Roles   []store.Role
	Binding store.Binding
}

type namedConnections struct {
	Name  string
	Items []connection
}

func (console *console) parseTemplates() (*template.Template, error) {
	tmpl := template.New("index.html")
	tmpl.Funcs(template.FuncMap{
		// content renders the template of the current page.
		"content": func(data pageData) (template.HTML, error) {
			var output bytes.Buffer
			err := tmpl.ExecuteTemplate(&output, data.Page, data.Content)
			return template.HTML(output.String()), err
		},
		"text":              displayText,
		"upper":             severityLabel,
		"formatName":        strings.ToUpper,
		"resource":          resourceLabel,
		"pathNode":          pathNodeLabel,
		"coverage":          coverageLabel,
		"title":             capitalize,
		"secretField":       secretField,
		"channel":           func(name string) string { return findChannelKind(name).Label },
		"short":             shortName,
		"percent":           func(value float64) string { return strconv.FormatFloat(value*100, 'f', 1, 64) + "%" },
		"add":               func(left, right int) int { return left + right },
		"networkCounts":     networkCounts,
		"findingsFor":       objectURL,
		"named":             func(name string, items []connection) namedConnections { return namedConnections{name, items} },
		"verificationLabel": verificationLabel,
		"verificationClass": verificationClass,
		"moment":            console.moment,
		"duration":          duration,
		"plural":            plural,
		"exact":             exact,
		"kilobytes":         func(size int) string { return strconv.Itoa((size+1023)>>10) + " KB" },
		"share":             func(part, whole int) int { return part * 100 / max(1, whole) },
		"outcome": func(name string) string {
			return requestOutcomes[slices.IndexFunc(requestOutcomes, func(item requestOutcome) bool { return item.name == name })].label
		},
		"join":            strings.Join,
		"points":          points,
		"signed":          signed,
		"boardRow":        func(frame pageData, item *board) boardRow { return boardRow{frame, item} },
		"boardTable":      func(frame pageData, name string, items []*board) boardTable { return boardTable{frame, name, items} },
		"change":          changeLabel,
		"chartOnly":       func(view dashboard.View) boardWidget { return boardWidget{View: view} },
		"roleForm":        func(roles []store.Role, binding store.Binding) roleForm { return roleForm{roles, binding} },
		"emptyBinding":    func() store.Binding { return store.Binding{} },
		"exact64":         func(value int64) string { return chart.Exact(float64(value)) },
		"categoryURL":     func(id string) string { return findingsURL("category", id) },
		"label":           valueLabel,
		"due":             func(item store.Finding) dueView { return newDue(item, console.now()) },
		"event":           eventText,
		"notes":           noteBlocks,
		"objectFindings":  func(object string) string { return findingsURL("object", object) },
		"caseDue":         func(item store.Case) dueView { return caseDue(item, console.now()) },
		"casePercent":     func(item store.Case) int { return item.TasksDone * 100 / max(1, item.Tasks) },
		"now":             console.now,
		"options":         func(empty, chosen string, items []string) choices { return choices{empty, chosen, items} },
		"priorities":      func() []string { return store.CasePriorities },
		"resolutions":     func() []string { return store.CaseResolutions },
		"taskStatuses":    func() []string { return store.TaskStatuses },
		"result":          func(name string) string { return resultLabels[name] },
		"techniqueBox":    func(exposure bool, box techniqueBox) shownTechnique { return shownTechnique{exposure, box} },
		"percentOf":       func(part, whole int) int { return part * 100 / max(1, whole) },
		"complianceTable": func(name string, rows []complianceRow) complianceTable { return complianceTable{name, rows} },
		"severities":      func() []string { return []string{"critical", "high", "medium", "low", "info"} },
		"state":           func(item store.Notification) monitorState { return messageStates[item.Status] },
		"lasted":          lasted,
		"ruleExamples":    ruleExamples,
		"ruleSkipped":     ruleSkipped,
		"plain":           chart.Plain,
		"round":           func(value float64) int { return int(math.Round(value)) },
	})
	return tmpl.ParseFS(embeddedFiles, "templates/*.html")
}

// framed is part of every screen that needs the frame, for example for the
// token of a form or for a permission.
type framed struct{ Frame pageData }

func (framed *framed) setFrame(data pageData) { framed.Frame = data }

func attackPathViews(cluster string, findings []domain.Finding) []attackPathView {
	views := make([]attackPathView, 0)
	for _, finding := range findings {
		if len(finding.AttackPath) == 0 {
			continue
		}
		view := attackPathView{
			Case:         caseURL(history.PathIDs(cluster, finding)...),
			Investigate:  investigateURL(findingRef(history.PathIDs(cluster, finding)[0]), cluster),
			RuleID:       finding.RuleID,
			Title:        finding.Title,
			Severity:     finding.Severity,
			PrimaryOWASP: finding.PrimaryOWASP,
			Start:        attackPathNodeViewFrom(finding.AttackPath[0].From),
			Hops:         make([]attackPathHopView, 0, len(finding.AttackPath)),
		}
		for _, step := range finding.AttackPath {
			view.Hops = append(view.Hops, attackPathHopView{
				Relationship: step.Relationship,
				Confidence:   step.Confidence,
				To:           attackPathNodeViewFrom(step.To),
			})
		}
		views = append(views, view)
	}
	return views
}

func attackPathNodeViewFrom(node domain.AttackPathNode) attackPathNodeView {
	return attackPathNodeView{Kind: node.Kind, Label: pathNodeLabel(node)}
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format("2006-01-02 15:04 UTC")
}

func coverageLabel(status domain.CoverageStatus) string {
	switch status {
	case domain.CoverageEvaluated:
		return "Evaluated"
	case domain.CoveragePartial:
		return "Partial"
	default:
		return "Not assessed"
	}
}

func shortName(value string) string {
	if runes := []rune(value); len(runes) > mapLabel {
		return string(runes[:mapLabel-1]) + "…"
	}
	return value
}

func displayText(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) && character != '\n' && character != '\t' {
			return -1
		}
		return character
	}, value)
}

func severityLabel(value domain.Severity) string {
	return capitalize(string(value))
}

func resourceLabel(resource domain.ResourceReference) string {
	if resource.Namespace != "" {
		return resource.Kind + "/" + resource.Namespace + "/" + resource.Name
	}
	return resource.Kind + "/" + resource.Name
}

func pathNodeLabel(node domain.AttackPathNode) string {
	if node.Resource != nil {
		return resourceLabel(*node.Resource)
	}
	name := node.Attributes["resource"]
	if name == "" {
		name = node.Attributes["url"]
	}
	if name == "" {
		return node.Kind
	}
	return node.Kind + "/" + name
}

// attackPathView is a presentation-only projection of a correlated finding.
// It does not traverse the graph or infer any additional relationship.
type attackPathView struct {
	// Case is the address that opens a case with the path and its findings.
	Case string
	// Investigate asks the assistant about it.
	Investigate  string
	RuleID       string
	Title        string
	Severity     domain.Severity
	PrimaryOWASP domain.OWASPCategory
	Start        attackPathNodeView
	Hops         []attackPathHopView
}

type attackPathNodeView struct {
	Kind  string
	Label string
}

type attackPathHopView struct {
	Relationship string
	Confidence   string
	To           attackPathNodeView
}

// exact writes a count with all its digits. The counters of a log are larger
// than an int on some computers.
func exact(value any) (string, error) {
	switch value := value.(type) {
	case int:
		return chart.Exact(float64(value)), nil
	case int64:
		return chart.Exact(float64(value)), nil
	}
	return "", fmt.Errorf("%T is not a count", value)
}
