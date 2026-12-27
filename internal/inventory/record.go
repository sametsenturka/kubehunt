package inventory

import (
	"cmp"
	"maps"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const everywhere = "*"

// Record compares a scan with what earlier scans saw and stores the changes.
func Record(tx *store.Tx, scan int64, cluster string, state domain.ClusterState, owners *ownership.Index) error {
	known, err := tx.Resources(cluster)
	if err != nil {
		return err
	}
	observed, err := tx.Observed(cluster)
	if err != nil {
		return err
	}
	view := newView(state)
	change := func(kind string, item store.Resource, fields []store.FieldChange) error {
		return tx.AddResourceChange(store.ResourceChange{
			ScanID: scan, ClusterID: cluster, Type: kind, Area: kinds[item.Kind].area, Object: item.Object,
			Kind: item.Kind, Namespace: item.Namespace, Name: item.Name, Team: item.Team, Fields: fields,
		})
	}
	current := describe(state, owners)
	slices.SortFunc(current, func(left, right store.Resource) int { return cmp.Compare(left.Object, right.Object) })
	for _, item := range current {
		item.ClusterID = cluster
		before, seen := known[item.Object]
		delete(known, item.Object)
		fields := difference(before.Settings, item.Settings)
		present := seen && before.GoneAt.IsZero()
		recreated := seen && before.UID != "" && item.UID != "" && before.UID != item.UID
		if present && !recreated && len(fields) == 0 && before.Team == item.Team && before.TeamSource == item.TeamSource && before.Declared == item.Declared && (before.UID != "" || item.UID == "") {
			if err := tx.SeeResource(before.ID); err != nil {
				return err
			}
			continue
		}
		if err := tx.SaveResource(item); err != nil {
			return err
		}
		switch {
		case recreated:
			err = change(store.ChangeRecreated, item, fields)
		case present && len(fields) > 0:
			err = change(store.ChangeModified, item, fields)
		case !present && (seen || covers(observed[item.Kind], item.Namespace)):
			err = change(store.ChangeAdded, item, difference(nil, item.Settings))
		}
		if err != nil {
			return err
		}
	}
	for _, object := range slices.Sorted(maps.Keys(known)) {
		item := known[object]
		if !item.GoneAt.IsZero() || !view.complete(item.Kind, item.Namespace) {
			continue
		}
		if err := tx.LoseResource(item.ID); err != nil {
			return err
		}
		if err := change(store.ChangeRemoved, item, nil); err != nil {
			return err
		}
	}
	return tx.SetObserved(cluster, view.extend(observed))
}

// view is the part of the cluster that one scan could read.
type view struct {
	scope []string
	gaps  map[domain.ResourceKind]bool
}

func newView(state domain.ClusterState) view {
	view := view{scope: state.Cluster.NamespaceScope, gaps: map[domain.ResourceKind]bool{}}
	for _, gap := range state.Gaps {
		view.gaps[gap.Kind] = true
	}
	return view
}

// Complete reports whether a scan has read every object of a kind in a namespace,
// so that a missing object is gone. For a kind that is no collection of its own,
// nothing at all may be missing.
func Complete(state domain.ClusterState, kind, namespace string) bool {
	return newView(state).complete(kind, namespace)
}

func (view view) complete(kind, namespace string) bool {
	tracked, known := kinds[kind]
	if known && view.gaps[tracked.collection] || !known && len(view.gaps) > 0 {
		return false
	}
	// A scan of some namespaces does not read objects of the whole cluster.
	return len(view.scope) == 0 || namespace != "" && slices.Contains(view.scope, namespace)
}

func (view view) extend(observed map[string][]string) map[string][]string {
	for kind, item := range kinds {
		if view.gaps[item.collection] || slices.Contains(observed[kind], everywhere) {
			continue
		}
		if len(view.scope) == 0 {
			observed[kind] = []string{everywhere}
			continue
		}
		observed[kind] = slices.Compact(slices.Sorted(slices.Values(append(observed[kind], view.scope...))))
	}
	return observed
}

func covers(namespaces []string, namespace string) bool {
	return slices.Contains(namespaces, everywhere) || namespace != "" && slices.Contains(namespaces, namespace)
}

func difference(before, after map[string]string) []store.FieldChange {
	changes := []store.FieldChange{}
	for name, value := range before {
		if after[name] != value {
			changes = append(changes, store.FieldChange{Field: name, Before: value, After: after[name]})
		}
	}
	for name, value := range after {
		if _, known := before[name]; !known {
			changes = append(changes, store.FieldChange{Field: name, After: value})
		}
	}
	slices.SortFunc(changes, func(left, right store.FieldChange) int { return cmp.Compare(left.Field, right.Field) })
	return changes
}
