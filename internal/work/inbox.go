package work

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// InboxSize is the largest number of items, so that the list can be emptied.
	InboxSize = 25
	// CriticalAsset is the tag for objects that the business depends on.
	CriticalAsset = "critical-asset"

	candidates = 20000
)

// Labels say why an item is high in the inbox.
const (
	LabelSignal     = "Signs of exploitation"
	LabelExposed    = "Internet exposed"
	LabelEscalation = "Privilege escalation"
	LabelExploited  = "Known exploited"
	LabelAsset      = "Critical asset"
	LabelLate       = "Past target"
	LabelNotFixed   = "Not fixed"
)

// InboxItem is one problem to work on. Findings with the same root cause are one
// item, because one fix ends all of them.
type InboxItem struct {
	// Finding is the most urgent one.
	store.Finding
	Labels []string `json:"labels"`
	Count  int      `json:"count"`
	IDs    []string `json:"finding_ids"`
	// Cause selects all findings of the item in a list.
	Cause query.Query `json:"-"`
}

// InboxQuery selects what can be in the inbox: open, not muted, not waiting for
// somebody else, and either severe or added by a rule.
var InboxQuery = mustParse("-state:resolved -muted:yes -status:(done OR waiting) -inbox:-1 (working_severity:>=high OR exploited:yes OR signal:yes OR inbox:1)")

func labels(item store.Finding) []string {
	var result []string
	for _, label := range []struct {
		name string
		set  bool
	}{
		{LabelSignal, item.Signaled}, {LabelExploited, item.KnownExploited}, {LabelExposed, item.Exposed},
		{LabelEscalation, item.Source == store.SourcePath || item.Category == "K02"},
		{LabelAsset, item.CriticalAsset || slices.ContainsFunc(item.Tags, func(tag string) bool { return strings.EqualFold(tag, CriticalAsset) })},
		{LabelLate, item.DueState == store.DueLate}, {LabelNotFixed, item.NotFixed},
	} {
		if label.set {
			result = append(result, label.name)
		}
	}
	return result
}

// Cause returns the key of the root cause of a finding, and what selects the
// other findings with the same one in its cluster.
func Cause(item store.Finding) (string, query.Query) { return cause(item) }

// cause names what has to change to fix the finding: a package in an image, a
// place in the code, or a setting that a namespace repeats.
func cause(item store.Finding) (string, query.Query) {
	selected := mustParse("")
	parts := []string{item.ClusterID, item.Source}
	add := func(field, value string) {
		parts = append(parts, value)
		selected = selected.Where(field, value)
	}
	switch item.Source {
	case store.SourceVulnerability:
		add("source", item.Source)
		add("object", item.Object)
		add("package", item.Package)
	case store.SourceCode:
		add("rule", item.Rule)
		add("object", item.Object)
	default:
		add("rule", item.Rule)
		add("namespace", item.Namespace)
	}
	return strings.Join(parts, "\x00"), selected
}

func rank(item store.Finding) int { return domain.Severity(item.WorkingSeverity).Rank() }

// compare puts the more urgent item first. The ID makes the order complete, so
// the same data always gives the same list.
func compare(left, right *InboxItem) int {
	asset := func(item *InboxItem) int {
		if slices.Contains(item.Labels, LabelAsset) {
			return 1
		}
		return 0
	}
	due := func(item *InboxItem) int64 {
		if item.DueAt.IsZero() {
			return 1 << 62
		}
		return item.DueAt.UnixMilli()
	}
	attacked := func(item *InboxItem) int {
		if item.Signaled {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(rank(right.Finding), rank(left.Finding)),
		cmp.Compare(attacked(right), attacked(left)),
		cmp.Compare(len(right.Labels), len(left.Labels)),
		cmp.Compare(asset(right), asset(left)),
		cmp.Compare(right.Risk, left.Risk),
		cmp.Compare(right.Count, left.Count),
		cmp.Compare(due(left), due(right)),
		cmp.Compare(left.ID, right.ID),
	)
}

// Inbox returns the most urgent items and how many there are in total.
func Inbox(ctx context.Context, database *store.Store, selection store.FindingQuery) ([]*InboxItem, int, error) {
	selection.Query = InboxQuery.And(selection.Query)
	findings, _, err := database.Findings(ctx, selection, store.Page{Sort: "working_severity", Limit: candidates})
	if err != nil {
		return nil, 0, err
	}
	items, total := Rank(findings)
	return items, total, nil
}

// Rank joins findings with the same root cause and sorts the items.
func Rank(findings []store.Finding) ([]*InboxItem, int) {
	groups := map[string]*InboxItem{}
	var items []*InboxItem
	for _, finding := range findings {
		single := &InboxItem{Finding: finding, Labels: labels(finding), Count: 1, IDs: []string{finding.ID}}
		key, selected := cause(finding)
		group, known := groups[key]
		if !known {
			single.Cause = selected
			groups[key], items = single, append(items, single)
			continue
		}
		group.Count++
		group.IDs = append(group.IDs, finding.ID)
		if compare(single, &InboxItem{Finding: group.Finding, Labels: labels(group.Finding), Count: 1}) < 0 {
			group.Finding = finding
		}
		for _, label := range single.Labels {
			if !slices.Contains(group.Labels, label) {
				group.Labels = append(group.Labels, label)
			}
		}
	}
	order := []string{LabelSignal, LabelExploited, LabelExposed, LabelEscalation, LabelAsset, LabelLate, LabelNotFixed}
	for _, item := range items {
		slices.SortFunc(item.Labels, func(left, right string) int { return slices.Index(order, left) - slices.Index(order, right) })
		slices.Sort(item.IDs)
	}
	slices.SortFunc(items, compare)
	return items[:min(len(items), InboxSize)], len(items)
}
