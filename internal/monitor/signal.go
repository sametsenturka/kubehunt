package monitor

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

var openSignals = func() query.Query {
	parsed, err := query.Parse(store.SignalSchema, "-status:"+store.SignalClosed)
	if err != nil {
		panic(err)
	}
	return parsed
}()

// attacks looks at the signs of an attack that nobody closed. Without them, a
// log that says nothing is missing data and not a good sign.
func (round *round) attacks(ctx context.Context, settings Settings, condition query.Query, known progress) (reading, error) {
	result := reading{state: store.MonitorNormal, progress: known, summary: "No open signal matches."}
	selection := store.SignalQuery{Query: openSignals.And(condition), Cluster: settings.Cluster, Now: round.now}
	count, err := round.Store.CountSignals(ctx, selection)
	if err != nil {
		return result, err
	}
	result.value, result.total = number(count), count
	if count == 0 {
		logs, err := round.Store.AuditLogs(ctx, settings.Cluster)
		if err != nil {
			return result, err
		}
		var silent []string
		for _, log := range logs {
			if log.Silent {
				silent = append(silent, log.Cluster)
			}
		}
		switch {
		case len(logs) == 0:
			result.state, result.value, result.summary = store.MonitorNoData, nil, "No audit log has arrived yet."
		case len(silent) > 0:
			result.state, result.value, result.summary = store.MonitorNoData, nil, "The audit log of "+strings.Join(silent, ", ")+" went silent. Nobody watches this cluster now."
		}
		return result, nil
	}
	items, err := round.Store.Signals(ctx, selection, store.Page{Limit: notify.Listed}, 0)
	if err != nil {
		return result, err
	}
	result.state, result.summary = store.MonitorAlarm, plural(count, "open signal")+" "+match(count)+" this monitor."
	result.news, result.progress.Event = items[0].ID > known.Event, max(items[0].ID, known.Event)
	if result.news {
		result.summary = "A sign of an attack: " + items[0].Title + ". " + result.summary
	}
	if round.Address != "" {
		result.url = round.Address + "/signals?" + url.Values{"cluster": {"all"}, "q": {selection.Query.String()}, "range": {"1y"}}.Encode()
	}
	for _, item := range items {
		if !slices.Contains(result.clusters, item.ClusterID) {
			result.clusters = append(result.clusters, item.ClusterID)
		}
		example := notify.Finding{Title: item.Title, Severity: item.Severity, Cluster: item.Cluster, Object: item.Identity}
		if round.Address != "" {
			example.URL = round.Address + "/signals/" + strconv.FormatInt(item.ID, 10) + "?" + url.Values{"cluster": {"all"}}.Encode()
		}
		result.named = append(result.named, example)
	}
	return result, nil
}
