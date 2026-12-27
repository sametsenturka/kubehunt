package detect

import (
	"context"
	"io"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Analysis is what a look at one file found.
type Analysis struct {
	Outcome
	Findings []AnalyzedSignal `json:"findings"`
	// Unjudged lists the rules that need a longer past than one file, and Blind
	// the ones whose events came without the content that they need.
	Unjudged []string `json:"not_assessed"`
	Blind    []string `json:"without_content"`
}

// AnalyzedSignal is a signal with its events.
type AnalyzedSignal struct {
	store.AuditSignal
	Events []store.AuditEvent `json:"examples"`
}

// Analyze judges a log file once and stores nothing. Files with several rotations
// can follow each other.
func Analyze(ctx context.Context, inputs ...io.Reader) (Analysis, error) {
	result := Analysis{Findings: []AnalyzedSignal{}, Unjudged: []string{}, Blind: []string{}}
	database, err := store.Open(ctx, "")
	if err != nil {
		return result, err
	}
	defer database.Close()
	const cluster = "log"
	if err := database.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.SaveCluster(cluster, "", domain.ClusterMetadata{Name: cluster})
		return err
	}); err != nil {
		return result, err
	}
	service := New(database)
	service.history = true
	for _, input := range inputs {
		batch, err := Read(input)
		if err != nil {
			return result, err
		}
		outcome, err := service.judge(ctx, cluster, batch, nil)
		if err != nil {
			return result, err
		}
		result.add(outcome)
		result.Skipped += outcome.Skipped
		result.Broken += outcome.Broken
	}
	logs, err := database.AuditLogs(ctx, cluster)
	if err != nil {
		return result, err
	}
	for _, rule := range Rules {
		if rule.Method == MethodNew {
			result.Unjudged = append(result.Unjudged, rule.ID)
		} else if len(logs) > 0 && !rule.Sees(logs[0].Blind) {
			result.Blind = append(result.Blind, rule.ID)
		}
	}
	everything, err := query.Parse(store.SignalSchema, "")
	if err != nil {
		return result, err
	}
	signals, err := database.Signals(ctx, store.SignalQuery{Query: everything, Now: database.Now()}, store.Page{Sort: "severity", Limit: 10000}, 0)
	if err != nil {
		return result, err
	}
	for _, signal := range signals {
		events, err := database.SignalEvents(ctx, signal.ID)
		if err != nil {
			return result, err
		}
		result.Findings = append(result.Findings, AnalyzedSignal{signal, events})
	}
	return result, nil
}
