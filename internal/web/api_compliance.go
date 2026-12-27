package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// complianceRoutes are the addresses for frameworks and their results.
var complianceRoutes = []route{
	{http.MethodGet, "compliance", auth.View, "", (*visit).apiCompliance},
	{http.MethodGet, "compliance/{id}", auth.View, "", (*visit).apiFrameworkResult},
	{http.MethodGet, "frameworks", auth.Administer, "", (*visit).apiFrameworks},
	{http.MethodPost, "frameworks", auth.Administer, "framework.create", (*visit).apiCreateFramework},
	{http.MethodGet, "frameworks/{id}", auth.Administer, "", (*visit).apiFramework},
	{http.MethodPut, "frameworks/{id}", auth.Administer, "framework.update", (*visit).apiUpdateFramework},
	{http.MethodDelete, "frameworks/{id}", auth.Administer, "framework.delete", (*visit).apiDeleteFramework},
}

// frameworkResult is a framework for one cluster without its controls.
type frameworkResult struct {
	Framework      string         `json:"framework"`
	Name           string         `json:"name"`
	Version        string         `json:"version"`
	Custom         bool           `json:"custom"`
	ClusterID      string         `json:"cluster_id"`
	Cluster        string         `json:"cluster"`
	Kubernetes     string         `json:"kubernetes_version"`
	Scan           int64          `json:"scan_id"`
	Ended          time.Time      `json:"scan_ended_at"`
	Score          *int           `json:"score"`
	WithExceptions *int           `json:"score_with_exceptions"`
	Coverage       int            `json:"coverage"`
	Change         *int           `json:"change"`
	Total          int            `json:"controls"`
	Counts         map[string]int `json:"results"`
	Limits         []string       `json:"limits"`
}

func newFrameworkResult(state frameworkState) frameworkResult {
	result := frameworkResult{
		Framework: state.ID, Name: state.Name, Version: state.Version, Custom: state.Custom, ClusterID: state.Scan.ClusterID, Cluster: state.Scan.Cluster, Kubernetes: state.Scan.Kubernetes,
		Scan: state.Scan.ID, Ended: state.Scan.EndedAt, Score: state.Score, WithExceptions: state.WithExceptions, Coverage: state.Coverage, Change: state.Change, Total: state.Total,
		Counts: map[string]int{}, Limits: append([]string{}, complianceLimits(state)...),
	}
	for _, name := range compliance.Results {
		result.Counts[name] = state.Counts[name]
	}
	return result
}

func (visit *visit) apiCompliance() error {
	if err := visit.known(); err != nil {
		return err
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	results, err := visit.frameworkResults()
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: results})
}

// frameworkResults evaluates every framework that fits each selected cluster.
func (visit *visit) frameworkResults() ([]frameworkResult, error) {
	frameworks, err := visit.frameworks()
	if err != nil {
		return nil, err
	}
	scans, err := visit.lastScans()
	if err != nil {
		return nil, err
	}
	results := []frameworkResult{}
	for _, scan := range scans {
		cluster, err := visit.clusterRules(scan, complianceDays)
		if err != nil {
			return nil, err
		}
		selected, notes := compliance.Select(frameworks, scan.Kubernetes)
		for _, framework := range selected {
			results = append(results, newFrameworkResult(visit.frameworkState(framework, notes[framework.ID], cluster, complianceDays)))
		}
	}
	return results, nil
}

type controlResult struct {
	Section string `json:"section"`
	compliance.Outcome
}

func (visit *visit) apiFrameworkResult() error {
	if err := visit.known(); err != nil {
		return err
	}
	state, _, err := visit.frameworkFor(visit.r.PathValue("id"), complianceDays)
	if err != nil {
		return err
	}
	answer := struct {
		frameworkResult
		Controls []controlResult `json:"control_results"`
	}{frameworkResult: newFrameworkResult(state)}
	for _, section := range state.Results {
		for _, outcome := range section.Outcomes {
			answer.Controls = append(answer.Controls, controlResult{section.ID, outcome})
		}
	}
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiFrameworks() error {
	if err := visit.known(); err != nil {
		return err
	}
	items, err := visit.database.Frameworks(visit.ctx(), "")
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: append([]store.Framework{}, items...)})
}

func (visit *visit) apiFramework() error {
	if err := visit.known(); err != nil {
		return err
	}
	return visit.sendFramework(http.StatusOK, visit.r.PathValue("id"))
}

func (visit *visit) sendFramework(status int, id string) error {
	item, err := visit.framework(id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, item)
}

func (visit *visit) sentFramework(item *store.Framework) error {
	var sent struct {
		Definition json.RawMessage `json:"definition"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	return visit.saveFramework(item, sent.Definition)
}

func (visit *visit) apiCreateFramework() error {
	var item store.Framework
	if err := visit.sentFramework(&item); err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"frameworks/"+url.PathEscape(item.ID))
	return visit.sendFramework(http.StatusCreated, item.ID)
}

func (visit *visit) apiUpdateFramework() error {
	item, err := visit.framework(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	if item.Version, err = visit.expectedVersion(); err != nil {
		return err
	}
	if err := visit.sentFramework(&item); err != nil {
		return err
	}
	return visit.sendFramework(http.StatusOK, item.ID)
}

func (visit *visit) apiDeleteFramework() error {
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if version < 1 {
		return store.ErrConflict
	}
	if err := visit.deleteFramework(visit.r.PathValue("id"), version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}
