package history

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/inventory"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

// clusterIdentity returns the UID of the kube-system namespace, and an ID made
// from the API server address for scans that cannot read it.
func clusterIdentity(state domain.ClusterState) (uid, fallback string) {
	for _, namespace := range state.Namespaces {
		if namespace.Metadata.Name == "kube-system" {
			uid = namespace.Metadata.UID
		}
	}
	sum := sha256.Sum256([]byte(state.Cluster.Server + "\x00" + state.Cluster.Name))
	return uid, "server-" + hex.EncodeToString(sum[:8])
}

// Record stores a completed scan and moves its findings through their life
// cycle. Everything happens in one transaction.
func Record(ctx context.Context, database *store.Store, id int64, result domain.ScanResult) (store.Scan, error) {
	if err := database.Write(ctx, func(tx *store.Tx) error { return record(tx, id, result) }); err != nil {
		return store.Scan{}, fmt.Errorf("record scan %d: %w", id, err)
	}
	return database.Scan(ctx, id)
}

func record(tx *store.Tx, id int64, result domain.ScanResult) error {
	result, results, err := currentRules(tx, result)
	if err != nil {
		return err
	}
	uid, fallback := clusterIdentity(result.State)
	cluster, err := tx.SaveCluster(uid, fallback, result.State.Cluster)
	if err != nil {
		return err
	}
	scanned, err := tx.Scanned(cluster)
	if err != nil {
		return err
	}
	known, err := tx.ClusterFindings(cluster)
	if err != nil {
		return err
	}
	byKey := make(map[string]store.Finding, len(known))
	for _, finding := range known {
		byKey[finding.Key] = finding
	}
	scan := store.Scan{ID: id, ClusterID: cluster, Scope: result.State.Cluster.NamespaceScope, Modules: modules(result), Gaps: len(result.State.Gaps), Kubernetes: result.State.Cluster.Version}
	failing := map[string]bool{}
	event := func(finding store.Finding, kind, before, after string) error {
		return tx.AddFindingEvent(store.FindingEvent{FindingID: finding.ID, ScanID: id, Type: kind, Before: before, After: after})
	}
	count := func(finding store.Finding) {
		scan.Open++
		if finding.Source == store.SourcePosture {
			failing[finding.Rule] = true
		}
		switch domain.Severity(finding.Severity) {
		case domain.SeverityCritical:
			scan.Critical++
		case domain.SeverityHigh:
			scan.High++
		}
		if finding.KnownExploited {
			scan.Exploited++
		}
	}

	settings, err := ownership.Load(tx, cluster)
	if err != nil {
		return err
	}
	owners := ownership.New(result.State, settings)
	entities := entity.New(result, owners)
	links := map[string][]string{}
	for _, item := range observe(result, owners) {
		finding := item.Finding
		finding.ClusterID, finding.LastSeen = cluster, tx.Now
		previous, seen := byKey[finding.Key]
		delete(byKey, finding.Key)
		if seen {
			finding.ID, finding.FirstSeen, finding.Reopened = previous.ID, previous.FirstSeen, previous.Reopened
		} else {
			finding.ID, finding.FirstSeen = findingID(cluster, finding.Key), tx.Now
		}
		reopened := seen && previous.State == store.StateResolved
		if reopened {
			finding.Reopened++
		}
		if err := tx.SaveFinding(finding); err != nil {
			return err
		}
		switch finding.Source {
		case store.SourceVulnerability:
			links[finding.ID] = entities.Image(finding.Namespace, finding.Name, item.workloads)
		case store.SourcePosture, store.SourcePath:
			links[finding.ID] = entities.Finding(*item.posture)
		}
		count(finding)
		var err error
		switch {
		case !seen:
			scan.Opened++
			err = event(finding, store.EventOpened, "", finding.Severity)
		case reopened:
			scan.Reopened++
			finding.Triage = previous.Triage
			if previous.WorkingSeverity == previous.Severity {
				finding.WorkingSeverity = finding.Severity
			}
			err = errors.Join(event(finding, store.EventReopened, store.StateResolved, store.StateOpen), work.Reopen(&finding, tx))
		}
		if err == nil && (!seen || reopened) {
			err = tx.OpenPeriod(finding.ID, !scanned)
		}
		if err == nil && seen && previous.Severity != finding.Severity {
			err = event(finding, store.EventSeverityChanged, previous.Severity, finding.Severity)
		}
		if err != nil {
			return err
		}
	}

	facts := newEvidence(result)
	for _, finding := range known {
		if _, missing := byKey[finding.Key]; !missing || finding.State == store.StateResolved {
			continue
		}
		switch facts.judge(finding) {
		case resolved:
			scan.Resolved++
			if err := tx.SetFindingState(finding.ID, store.StateResolved, tx.Now); err != nil {
				return err
			}
			if err := tx.ClosePeriod(finding.ID); err != nil {
				return err
			}
			if err := event(finding, store.EventResolved, finding.State, store.StateResolved); err != nil {
				return err
			}
			continue
		case notObserved:
			scan.NotObserved++
			if finding.State != store.StateNotObserved {
				if err := tx.SetFindingState(finding.ID, store.StateNotObserved, finding.ResolvedAt); err != nil {
					return err
				}
			}
		}
		count(finding)
	}

	if err := saveEntities(tx, cluster, entities, links); err != nil {
		return err
	}
	if err := work.Scanned(tx, cluster, id); err != nil {
		return err
	}
	// Automation can mute findings, so the scores come after it.
	if err := entity.SaveScores(tx, cluster); err != nil {
		return err
	}
	scan.Rules, scan.Score = posture(result.Coverage, failing)
	if err := inventory.Record(tx, id, cluster, result.State, owners); err != nil {
		return err
	}
	if result.Images != nil {
		if err := tx.SaveImages(cluster, scan.Scope, scan.Gaps > 0, scannedImages(result, owners)); err != nil {
			return err
		}
	}
	checkCoverage := result.Coverage
	if len(result.CloudRules) > 0 {
		checkCoverage = append(append([]domain.CategoryCoverage(nil), result.Coverage...), domain.CategoryCoverage{Rules: result.CloudRules})
	}
	if err := tx.SaveChecks(id, cluster, checkCoverage); err != nil {
		return err
	}
	if err := tx.SaveRuleResults(id, cluster, results); err != nil {
		return err
	}
	if err := tx.SaveSnapshot(id, result); err != nil {
		return err
	}
	assets, unowned, err := tx.AssetCounts(cluster, entity.OwnedKinds())
	if err != nil {
		return err
	}
	scan.Assets, scan.Unowned = &assets, &unowned
	if err := tx.CompleteScan(scan); err != nil {
		return err
	}
	if result.State.Cloud != nil {
		if err := tx.SaveCloudScanContext(id, result.State.Cloud); err != nil {
			return err
		}
		if err := tx.LinkCloudClusterByScan(id, cluster, uid); err != nil {
			return err
		}
	}
	return nil
}

// saveEntities stores what the findings count on. A finding that this scan did
// not see keeps its links.
func saveEntities(tx *store.Tx, cluster string, entities *entity.Index, links map[string][]string) error {
	ids, err := entities.Save(tx, cluster)
	if err != nil {
		return err
	}
	for finding, objects := range links {
		linked := make([]int64, len(objects))
		for index, object := range objects {
			linked[index] = ids[object]
		}
		if err := tx.LinkEntities(finding, linked); err != nil {
			return err
		}
	}
	return errors.Join(tx.RefreshCriticalAssets(cluster), tx.RefreshSignaled(cluster))
}

func modules(result domain.ScanResult) []string {
	var names []string
	if result.Images != nil {
		names = append(names, "images")
	}
	if result.Code != nil {
		names = append(names, "code")
	}
	return names
}

// weights says how much a rule counts in the posture score.
var weights = map[domain.Severity]int{domain.SeverityCritical: 10, domain.SeverityHigh: 5, domain.SeverityMedium: 2, domain.SeverityLow: 1}

// posture returns the number of assessed rules, and the weighted share of them
// that have no open finding. Rules that could not run count for neither side.
func posture(coverage []domain.CategoryCoverage, failing map[string]bool) (int, *int) {
	rules, passed, total := 0, 0, 0
	for _, category := range coverage {
		for _, rule := range category.Rules {
			if rule.Status != domain.CoverageEvaluated && !failing[rule.RuleID] {
				continue
			}
			rules++
			total += weights[rule.Severity]
			if !failing[rule.RuleID] {
				passed += weights[rule.Severity]
			}
		}
	}
	if total == 0 {
		return rules, nil
	}
	score := passed * 100 / total
	return rules, &score
}
