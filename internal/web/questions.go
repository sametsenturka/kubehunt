package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// toolPaths is how many open attack paths one question looks through.
const toolPaths = 2000

// toolFinding is a finding without the people who work on it.
type toolFinding struct {
	Ref       string    `json:"ref"`
	Title     string    `json:"title"`
	Rule      string    `json:"rule"`
	Source    string    `json:"source"`
	Severity  string    `json:"severity"`
	Risk      int       `json:"risk"`
	State     string    `json:"state"`
	Cluster   string    `json:"cluster"`
	Asset     string    `json:"asset,omitempty"`
	Team      string    `json:"team,omitempty"`
	Muted     bool      `json:"muted,omitempty"`
	Exposed   bool      `json:"exposed,omitempty"`
	Critical  bool      `json:"on_critical_asset,omitempty"`
	Signaled  bool      `json:"attack_signal,omitempty"`
	Image     string    `json:"image,omitempty"`
	Package   string    `json:"package,omitempty"`
	Fixable   bool      `json:"fix_available,omitempty"`
	Exploited bool      `json:"known_exploited,omitempty"`
	CVSS      float64   `json:"cvss,omitempty"`
	EPSS      float64   `json:"epss,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

func findingRef(id string) string { return "finding:" + id }
func assetRef(id int64) string    { return "asset:" + strconv.FormatInt(id, 10) }
func signalRef(id int64) string   { return "signal:" + strconv.FormatInt(id, 10) }

func newToolFinding(item store.Finding) toolFinding {
	return toolFinding{
		Ref: findingRef(item.ID), Title: item.Title, Rule: item.Rule, Source: item.Source, Severity: cmp.Or(item.WorkingSeverity, item.Severity), Risk: item.Risk, State: item.State, Cluster: item.Cluster, Asset: item.Object, Team: item.Team, Muted: item.Muted,
		Exposed: item.Exposed, Critical: item.CriticalAsset, Signaled: item.Signaled, Image: item.Image, Package: item.Package, Fixable: item.FixAvailable, Exploited: item.KnownExploited, CVSS: item.CVSS, EPSS: item.EPSS, FirstSeen: item.FirstSeen, LastSeen: item.LastSeen,
	}
}

type findingsQuestion struct {
	Query string `json:"query,omitempty" jsonschema:"Search, such as severity:critical namespace:shop."`
	toolCluster
	toolPage
}

func (visit *visit) toolFindings(sent findingsQuestion, room int) (toolAnswer, error) {
	size, err := sent.size(room)
	if err != nil {
		return toolAnswer{}, err
	}
	parsed, err := query.Parse(store.FindingSchema, cmp.Or(strings.TrimSpace(sent.Query), openFindings.String()))
	if err != nil {
		return toolAnswer{}, err
	}
	selection := store.FindingQuery{Query: parsed, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
	total, err := visit.database.CountFindings(visit.ctx(), selection)
	if err != nil {
		return toolAnswer{}, err
	}
	items, next, err := visit.database.Findings(visit.ctx(), selection, store.Page{Sort: "severity", Limit: size, After: sent.Cursor})
	if err != nil {
		return toolAnswer{}, err
	}
	answer := toolAnswer{Count: len(items), Total: &total, Next: next}
	data := []toolFinding{}
	for _, item := range items {
		data = append(data, newToolFinding(item))
		answer.refs = append(answer.refs, findingRef(item.ID))
	}
	answer.Data = data
	return answer, nil
}

type findingQuestion struct {
	ID string `json:"id" jsonschema:"The ID of the finding, or its ref."`
	toolCluster
}

func (visit *visit) toolFinding(sent findingQuestion, _ int) (toolAnswer, error) {
	item, err := visit.database.Finding(visit.ctx(), strings.TrimPrefix(strings.TrimSpace(sent.ID), findingRef("")), visit.access())
	if err != nil {
		return toolAnswer{}, err
	}
	if cluster := visit.cluster.filter(); cluster != "" && cluster != item.ClusterID {
		return toolAnswer{}, store.ErrNotFound
	}
	complete, err := visit.complete(item)
	if err != nil {
		return toolAnswer{}, err
	}
	data := struct {
		toolFinding
		Reopened int      `json:"reopened_count,omitempty"`
		Tags     []string `json:"tags,omitempty"`
		Details  any      `json:"details,omitempty"`
	}{newToolFinding(item), item.Reopened, item.Tags, complete.Details}
	answer := toolAnswer{Count: 1, Data: data, refs: []string{findingRef(item.ID)}}
	if item.Object != "" {
		// The asset is there only if the last scan saw it.
		asset, err := visit.database.AssetByObject(visit.ctx(), item.ClusterID, item.Object, visit.access())
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return toolAnswer{}, err
		}
		if err == nil {
			answer.Summary = struct {
				Asset string `json:"asset_ref"`
			}{assetRef(asset)}
			answer.refs = append(answer.refs, assetRef(asset))
		}
	}
	return answer, nil
}

var pathDirections = []string{"from", "to", "any"}

type pathsQuestion struct {
	Asset     string `json:"asset,omitempty" jsonschema:"The asset as Kind/namespace/name, or Kind/name without a namespace, or its ref."`
	Direction string `json:"direction,omitempty" jsonschema:"Paths that start at the asset, that end at it, or that touch it anywhere. The default is any."`
	toolCluster
	toolPage
}

type toolStep struct {
	From         string `json:"from"`
	Relationship string `json:"relationship"`
	To           string `json:"to"`
	Confidence   string `json:"confidence,omitempty"`
}

type toolPath struct {
	toolFinding
	Steps       []toolStep `json:"steps"`
	Description string     `json:"description"`
	Fix         string     `json:"fix"`
	Support     []string   `json:"supporting_findings"`
}

func nodeName(node domain.AttackPathNode) string {
	if node.Resource != nil {
		return store.ObjectName(node.Resource.Kind, node.Resource.Namespace, node.Resource.Name)
	}
	return cmp.Or(node.ID, node.Kind)
}

func (visit *visit) toolAttackPaths(sent pathsQuestion, room int) (toolAnswer, error) {
	wanted, cluster := strings.TrimSpace(sent.Asset), visit.cluster.filter()
	if text, found := strings.CutPrefix(wanted, "asset:"); found {
		id, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return toolAnswer{}, store.ErrNotFound
		}
		asset, err := visit.database.Asset(visit.ctx(), id, visit.access())
		if err != nil {
			return toolAnswer{}, err
		}
		if cluster != "" && cluster != asset.ClusterID {
			return toolAnswer{}, store.ErrNotFound
		}
		wanted, cluster = asset.Object, asset.ClusterID
	}
	if sent.Direction != "" && !slices.Contains(pathDirections, sent.Direction) {
		return toolAnswer{}, refuse(http.StatusBadRequest, "The direction is from, to, or any.")
	}
	items, _, err := visit.database.Findings(visit.ctx(), store.FindingQuery{Query: openFindings.Where("source", store.SourcePath), Access: visit.access(), Cluster: cluster, Now: visit.now}, store.Page{Sort: "severity", Limit: toolPaths, Details: true})
	if err != nil {
		return toolAnswer{}, err
	}
	var paths []toolPath
	for _, item := range items {
		detail := findingDetail{Finding: item}
		if err := detail.decode(visit.access()); err != nil {
			return toolAnswer{}, err
		}
		if detail.Posture == nil || len(detail.Posture.AttackPath) == 0 {
			continue // A part of the path is out of sight.
		}
		steps := detail.Posture.AttackPath
		path := toolPath{toolFinding: newToolFinding(item), Description: detail.Posture.Description, Fix: detail.Posture.Remediation, Support: []string{}}
		starts, ends, touches := nodeName(steps[0].From) == wanted, nodeName(steps[len(steps)-1].To) == wanted, false
		for _, step := range steps {
			from, to := nodeName(step.From), nodeName(step.To)
			touches = touches || from == wanted || to == wanted
			path.Steps = append(path.Steps, toolStep{from, step.Relationship, to, step.Confidence})
		}
		if wanted != "" && !(sent.Direction == "from" && starts || sent.Direction == "to" && ends || sent.Direction != "from" && sent.Direction != "to" && touches) {
			continue
		}
		for _, id := range history.PathIDs(item.ClusterID, *detail.Posture)[1:] {
			path.Support = append(path.Support, findingRef(id))
		}
		paths = append(paths, path)
	}
	total := len(paths)
	paths, next, err := cut(paths, sent.toolPage, room)
	if err != nil {
		return toolAnswer{}, err
	}
	var support []string
	for _, path := range paths {
		support = append(support, path.Support...)
	}
	known, err := visit.knownFindings(support)
	if err != nil {
		return toolAnswer{}, err
	}
	answer := toolAnswer{Count: len(paths), Total: &total, Data: paths, Next: next}
	for index := range paths {
		paths[index].Support = keep(paths[index].Support, func(ref string) bool { return known[ref] })
		answer.refs = append(append(answer.refs, paths[index].Ref), paths[index].Support...)
	}
	return answer, nil
}

// knownFindings says which findings still have a record that the person can see.
func (visit *visit) knownFindings(refs []string) (map[string]bool, error) {
	known := map[string]bool{}
	ids := []string{}
	for _, ref := range refs {
		ids = append(ids, strings.TrimPrefix(ref, findingRef("")))
	}
	items, _, err := visit.database.Findings(visit.ctx(), store.FindingQuery{IDs: ids, Access: visit.access(), Now: visit.now}, store.Page{Sort: "severity", Limit: len(ids) + 1})
	for _, item := range items {
		known[findingRef(item.ID)] = true
	}
	return known, err
}

type entityQuestion struct {
	Asset string `json:"asset" jsonschema:"The asset as Kind/namespace/name, or Kind/name without a namespace, or its ref or ID."`
	toolCluster
}

type toolRelation struct {
	Ref      string `json:"ref"`
	Asset    string `json:"asset"`
	Relation string `json:"relation"`
	Detail   string `json:"detail,omitempty"`
	Outgoing bool   `json:"outgoing"`
}

type toolReason struct {
	Ref      string  `json:"ref"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"`
	Count    int     `json:"findings"`
	Points   float64 `json:"points"`
}

type toolAsset struct {
	Ref         string            `json:"ref"`
	Cluster     string            `json:"cluster"`
	Asset       string            `json:"asset"`
	State       string            `json:"state"`
	Team        string            `json:"team,omitempty"`
	TeamSource  string            `json:"team_source,omitempty"`
	Environment string            `json:"environment,omitempty"`
	Critical    bool              `json:"critical_asset"`
	Exposed     bool              `json:"exposed"`
	Reachable   *int              `json:"reachable_workloads"`
	Score       int               `json:"score"`
	Partial     bool              `json:"score_is_minimum"`
	Band        string            `json:"band"`
	Findings    int               `json:"open_findings"`
	Signs       []store.Signal    `json:"why_it_matters"`
	Missing     []string          `json:"not_assessed"`
	FirstSeen   time.Time         `json:"first_seen"`
	LastSeen    time.Time         `json:"last_seen"`
	Reasons     []toolReason      `json:"score_reasons"`
	Labels      map[string]string `json:"labels,omitempty"`
	Settings    map[string]string `json:"settings,omitempty"`
	Related     []toolRelation    `json:"related"`
	Unlisted    int               `json:"related_not_listed,omitempty"`
}

// assetID finds an asset by its number, its ref, or its name.
func (visit *visit) assetID(text string) (int64, error) {
	text = strings.TrimPrefix(strings.TrimSpace(text), "asset:")
	if id, err := strconv.ParseInt(text, 10, 64); err == nil {
		return id, nil
	}
	var found []int64
	for _, item := range visit.cluster.options {
		if item.ID == "" || !visit.cluster.All && item.Key != visit.cluster.Key {
			continue
		}
		id, err := visit.database.AssetByObject(visit.ctx(), item.ID, text, visit.access())
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		found = append(found, id)
	}
	switch len(found) {
	case 0:
		return 0, store.ErrNotFound
	case 1:
		return found[0], nil
	}
	return 0, refuse(http.StatusBadRequest, "%d clusters have an asset with this name. Name the cluster too.", len(found))
}

func (visit *visit) toolEntity(sent entityQuestion, _ int) (toolAnswer, error) {
	id, err := visit.assetID(sent.Asset)
	if err != nil {
		return toolAnswer{}, err
	}
	asset, err := visit.riskyAsset(id, visit.access())
	if err != nil {
		return toolAnswer{}, err
	}
	if cluster := visit.cluster.filter(); cluster != "" && cluster != asset.ClusterID {
		return toolAnswer{}, store.ErrNotFound
	}
	data := toolAsset{
		Ref: assetRef(id), Cluster: asset.Cluster, Asset: asset.Object, State: asset.State, Team: asset.Team, TeamSource: asset.TeamSource, Environment: asset.Environment, Critical: asset.Critical(), Exposed: asset.Exposed, Reachable: asset.Reachable,
		Score: asset.Score.Value, Partial: asset.Partial(), Band: asset.Band().Name, Findings: asset.Score.Findings, Signs: append([]store.Signal{}, asset.Signals...), Missing: append([]string{}, asset.Missing...), FirstSeen: asset.FirstSeen, LastSeen: asset.LastSeen, Reasons: []toolReason{}, Labels: asset.Labels, Related: []toolRelation{},
	}
	answer := toolAnswer{Count: 1, refs: []string{data.Ref}}
	for _, item := range asset.Score.Contributions[:min(len(asset.Score.Contributions), reasonLimit)] {
		data.Reasons = append(data.Reasons, toolReason{findingRef(item.ID), item.Title, item.Severity, item.Count, hundredth(item.Points)})
		answer.refs = append(answer.refs, findingRef(item.ID))
	}
	if data.Settings, err = visit.database.Resource(visit.ctx(), asset.ClusterID, asset.Object); err != nil && !errors.Is(err, store.ErrNotFound) {
		return toolAnswer{}, err
	}
	related, err := visit.database.RelatedAssets(visit.ctx(), id, visit.access())
	if err != nil {
		return toolAnswer{}, err
	}
	for index, item := range related {
		if index == toolRecords {
			data.Unlisted = len(related) - toolRecords
			break
		}
		data.Related = append(data.Related, toolRelation{assetRef(item.ID), item.Object, item.Relation, item.Detail, item.Outgoing})
		answer.refs = append(answer.refs, assetRef(item.ID))
	}
	answer.Data = data
	return answer, nil
}

type analyticsQuestion struct {
	Metric   string   `json:"metric" jsonschema:"What to measure."`
	Query    string   `json:"query,omitempty" jsonschema:"Search that limits the findings."`
	Group    []string `json:"group_by,omitempty" jsonschema:"One or two fields of the search, such as severity or namespace."`
	Range    string   `json:"range,omitempty" jsonschema:"The period. The default is 30d."`
	Timeline bool     `json:"timeline,omitempty" jsonschema:"Return the value for each step of the period, with at most one group."`
	Compare  bool     `json:"compare,omitempty" jsonschema:"Add the value of the period before."`
	toolCluster
	toolPage
}

func (visit *visit) toolAnalytics(sent analyticsQuestion, room int) (toolAnswer, error) {
	result, err := visit.analyze(analysis{Metric: sent.Metric, Query: sent.Query, Groups: sent.Group, Range: sent.Range, Timeline: sent.Timeline, Compare: sent.Compare})
	if err != nil {
		return toolAnswer{}, err
	}
	var steps []time.Time
	if sent.Timeline {
		steps = starts(result.Range)
	}
	answer := toolAnswer{Summary: struct {
		Metric analytics.Metric `json:"metric"`
		Range  analytics.Span   `json:"range"`
		Steps  []time.Time      `json:"steps,omitempty"`
	}{result.Metric, result.Range, steps}}
	if sent.Timeline {
		series, next, err := cut(result.Series, sent.toolPage, room)
		if err != nil {
			return toolAnswer{}, err
		}
		for index := range series {
			series[index].Lists = nil
		}
		total := len(result.Series)
		answer.Data, answer.Count, answer.Total, answer.Next = series, len(series), &total, next
		return answer, nil
	}
	rows, next, err := cut(result.Rows, sent.toolPage, room)
	if err != nil {
		return toolAnswer{}, err
	}
	total := len(result.Rows)
	answer.Data, answer.Count, answer.Total, answer.Next = rows, len(rows), &total, next
	return answer, nil
}

// Continuing findings are only counted, because nothing happened to them.
var scanChanges = []string{"opened", "resolved", "unchecked"}

type compareQuestion struct {
	From   int64  `json:"from,omitempty" jsonschema:"ID of the older scan."`
	To     int64  `json:"to,omitempty" jsonschema:"ID of the newer scan. The default is the last one."`
	Change string `json:"change,omitempty" jsonschema:"Only one kind of change. Unchecked findings are missing in the newer scan, which did not prove that they are gone."`
	toolCluster
	toolPage
}

type toolChange struct {
	Change string `json:"change"`
	// Ref is empty if KubeHunt does not keep the finding any more.
	Ref      string `json:"ref,omitempty"`
	Title    string `json:"title"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Asset    string `json:"asset,omitempty"`
}

// comparedScans returns the two scans of a question, the older one first.
func (visit *visit) comparedScans(sent compareQuestion) (older, newer store.Scan, err error) {
	filter := store.ScanFilter{Statuses: []string{store.ScanSucceeded}, Limit: 1}
	if visit.cluster.filter() != "" {
		filter.Clusters = []string{visit.cluster.filter()}
	}
	if sent.To != 0 {
		if newer, err = visit.database.Scan(visit.ctx(), sent.To); err != nil {
			return older, newer, err
		}
	} else {
		if len(filter.Clusters) == 0 && sent.From != 0 {
			first, err := visit.database.Scan(visit.ctx(), sent.From)
			if err != nil {
				return older, newer, err
			}
			filter.Clusters = []string{first.ClusterID}
		}
		if len(filter.Clusters) == 0 {
			return older, newer, refuse(http.StatusBadRequest, "Name one cluster, or two scans.")
		}
		found, err := visit.database.Scans(visit.ctx(), filter)
		if err != nil {
			return older, newer, err
		}
		if len(found) == 0 {
			return older, newer, errNoScan
		}
		newer = found[0]
	}
	if sent.From != 0 {
		older, err = visit.database.Scan(visit.ctx(), sent.From)
	} else {
		filter.Clusters, filter.Before = []string{newer.ClusterID}, newer.ID
		var found []store.Scan
		if found, err = visit.database.Scans(visit.ctx(), filter); err == nil && len(found) == 0 {
			err = refuse(http.StatusNotFound, "There is no completed scan before this one.")
		}
		if err == nil {
			older = found[0]
		}
	}
	if err != nil {
		return older, newer, err
	}
	if older.EndedAt.After(newer.EndedAt) {
		older, newer = newer, older
	}
	if older.Status != store.ScanSucceeded || newer.Status != store.ScanSucceeded || older.ClusterID != newer.ClusterID || older.ID == newer.ID || visit.cluster.filter() != "" && visit.cluster.filter() != newer.ClusterID {
		return older, newer, refuse(http.StatusBadRequest, "Choose two different completed scans of the same cluster.")
	}
	return older, newer, nil
}

func (visit *visit) toolCompare(sent compareQuestion, room int) (toolAnswer, error) {
	if err := visit.needsEverything(); err != nil {
		return toolAnswer{}, err
	}
	if sent.Change != "" && !slices.Contains(scanChanges, sent.Change) {
		return toolAnswer{}, refuse(http.StatusBadRequest, "The change is %s.", strings.Join(scanChanges, ", "))
	}
	older, newer, err := visit.comparedScans(sent)
	if err != nil {
		return toolAnswer{}, err
	}
	difference, err := visit.compareScans(older, newer)
	if errors.Is(err, store.ErrNotFound) {
		return toolAnswer{}, refuse(http.StatusNotFound, "One of these scans is older than the time that complete results are kept.")
	}
	if err != nil {
		return toolAnswer{}, err
	}
	changes := []toolChange{}
	for index, items := range [][]store.Finding{difference.Opened, difference.Resolved, difference.Unchecked} {
		if sent.Change != "" && sent.Change != scanChanges[index] {
			continue
		}
		for _, item := range items {
			changes = append(changes, toolChange{scanChanges[index], findingRef(item.ID), item.Title, item.Rule, item.Severity, item.Object})
		}
	}
	total := len(changes)
	changes, next, err := cut(changes, sent.toolPage, room)
	if err != nil {
		return toolAnswer{}, err
	}
	var refs []string
	for _, item := range changes {
		refs = append(refs, item.Ref)
	}
	known, err := visit.knownFindings(refs)
	if err != nil {
		return toolAnswer{}, err
	}
	type side struct {
		ID    int64     `json:"scan_id"`
		Ended time.Time `json:"scan_ended_at"`
		Score *int      `json:"score"`
		Rules int       `json:"rules_assessed"`
	}
	answer := toolAnswer{Count: len(changes), Total: &total, Data: changes, Next: next, refs: keep(refs, func(ref string) bool { return known[ref] })}
	for index := range changes {
		if !known[changes[index].Ref] {
			changes[index].Ref = ""
		}
	}
	answer.Summary = struct {
		Cluster    string `json:"cluster"`
		From       side   `json:"from"`
		To         side   `json:"to"`
		Opened     int    `json:"opened"`
		Resolved   int    `json:"resolved"`
		Unchecked  int    `json:"unchecked"`
		Continuing int    `json:"continuing"`
		// Comparable is false if the scans did not look at the same things.
		Comparable bool `json:"same_coverage"`
	}{newer.Cluster, side{older.ID, older.EndedAt, older.Score, older.Rules}, side{newer.ID, newer.EndedAt, newer.Score, newer.Rules}, len(difference.Opened), len(difference.Resolved), len(difference.Unchecked), len(difference.Continuing), sameCoverage(older, newer)}
	return answer, nil
}

// sameCoverage reports whether the numbers of two scans can be compared.
func sameCoverage(older, newer store.Scan) bool {
	return slices.Equal(older.Scope, newer.Scope) && slices.Equal(older.Modules, newer.Modules) && older.Rules == newer.Rules && newer.Gaps <= older.Gaps
}

var controlResults = compliance.Results

type complianceQuestion struct {
	Framework string `json:"framework,omitempty" jsonschema:"ID of a framework from the answer without one."`
	Result    string `json:"result,omitempty" jsonschema:"Only controls with this result. It needs a framework."`
	toolCluster
	toolPage
}

type toolControl struct {
	Section  string   `json:"section"`
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Result   string   `json:"result"`
	Severity string   `json:"severity,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Rules    []string `json:"rules"`
	Checked  int      `json:"checked"`
	Failing  int      `json:"failing"`
	Excepted bool     `json:"fails_only_with_muted_findings,omitempty"`
}

func (visit *visit) toolCompliance(sent complianceQuestion, room int) (toolAnswer, error) {
	if err := visit.needsEverything(); err != nil {
		return toolAnswer{}, err
	}
	if sent.Result != "" && !slices.Contains(controlResults, sent.Result) {
		return toolAnswer{}, refuse(http.StatusBadRequest, "The result is %s.", strings.Join(controlResults, ", "))
	}
	if sent.Framework == "" {
		if sent.Result != "" {
			return toolAnswer{}, refuse(http.StatusBadRequest, "Name a framework to list its controls.")
		}
		results, err := visit.frameworkResults()
		if err != nil {
			return toolAnswer{}, err
		}
		total := len(results)
		results, next, err := cut(results, sent.toolPage, room)
		return toolAnswer{Count: len(results), Total: &total, Data: results, Next: next}, err
	}
	state, _, err := visit.frameworkFor(sent.Framework, 1)
	if err != nil {
		return toolAnswer{}, err
	}
	controls := []toolControl{}
	for _, section := range state.Results {
		for _, outcome := range section.Outcomes {
			if sent.Result != "" && outcome.Result != sent.Result {
				continue
			}
			controls = append(controls, toolControl{section.ID, outcome.ID, outcome.Title, outcome.Result, outcome.Severity, outcome.Reason, slices.Concat([]string{}, outcome.Rules, outcome.Partial), outcome.Checked, outcome.Failing, outcome.Excepted})
		}
	}
	total := len(controls)
	controls, next, err := cut(controls, sent.toolPage, room)
	return toolAnswer{Summary: newFrameworkResult(state), Count: len(controls), Total: &total, Data: controls, Next: next}, err
}

type signalsQuestion struct {
	Query string `json:"query,omitempty" jsonschema:"Search, such as status:open severity:high."`
	toolCluster
	toolPage
}

type toolSignal struct {
	Ref      string    `json:"ref"`
	Title    string    `json:"title"`
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Cluster  string    `json:"cluster"`
	Identity string    `json:"identity"`
	Address  string    `json:"source_address,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Events   int       `json:"events"`
	Assets   []string  `json:"assets"`
	FirstAt  time.Time `json:"first_event_at"`
	LastAt   time.Time `json:"last_event_at"`
}

func (visit *visit) toolSignals(sent signalsQuestion, room int) (toolAnswer, error) {
	if err := visit.needsEverything(); err != nil {
		return toolAnswer{}, err
	}
	size, err := sent.size(room)
	if err != nil {
		return toolAnswer{}, err
	}
	before, err := sent.after()
	if err != nil {
		return toolAnswer{}, err
	}
	parsed, err := query.Parse(store.SignalSchema, sent.Query)
	if err != nil {
		return toolAnswer{}, err
	}
	selection := store.SignalQuery{Query: parsed, Cluster: visit.cluster.filter(), Now: visit.now}
	total, err := visit.database.CountSignals(visit.ctx(), selection)
	if err != nil {
		return toolAnswer{}, err
	}
	items, err := visit.database.Signals(visit.ctx(), selection, store.Page{Limit: size + 1}, before)
	if err != nil {
		return toolAnswer{}, err
	}
	logs, err := visit.database.AuditLogs(visit.ctx(), visit.cluster.filter())
	if err != nil {
		return toolAnswer{}, err
	}
	type heard struct {
		Cluster string    `json:"cluster_id"`
		Last    time.Time `json:"last_event_at"`
	}
	known := []heard{}
	for _, item := range logs {
		known = append(known, heard{item.ClusterID, item.LastAt})
	}
	answer := toolAnswer{Total: &total, Summary: struct {
		// Without a log, no signal says nothing.
		Logs []heard `json:"clusters_with_an_audit_log"`
	}{known}}
	if len(items) > size {
		items = items[:size]
		answer.Next = strconv.FormatInt(items[size-1].ID, 10)
	}
	data := []toolSignal{}
	for _, item := range items {
		data = append(data, toolSignal{signalRef(item.ID), item.Title, item.Rule, item.Severity, item.Status, item.Cluster, item.Identity, item.Address, item.Detail, item.Count, append([]string{}, item.Objects...), item.FirstAt, item.LastAt})
		answer.refs = append(answer.refs, signalRef(item.ID))
	}
	answer.Count, answer.Data = len(data), data
	return answer, nil
}
