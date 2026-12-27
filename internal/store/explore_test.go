package store

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
)

var noon = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

// fill stores count findings in ten namespaces. Every fourth one is resolved.
func fill(t testing.TB, database *Store, count int) {
	t.Helper()
	severities := []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow, domain.SeverityInfo}
	database.Now = func() time.Time { return noon }
	if err := database.Write(t.Context(), func(tx *Tx) error {
		cluster, err := tx.SaveCluster("one", "", domain.ClusterMetadata{Name: "prod", Server: "https://prod.test"})
		if err != nil {
			return err
		}
		for index := range count {
			severity := severities[index%len(severities)]
			item := Finding{
				ID: fmt.Sprintf("f%05d", index), ClusterID: cluster, Key: fmt.Sprint(index), Source: SourcePosture, Rule: fmt.Sprintf("RULE-%d", index%50), Title: "Privileged container",
				Severity: string(severity), SeverityRank: severity.Rank(), Category: fmt.Sprintf("K0%d", index%9+1), Kind: "Deployment", Namespace: fmt.Sprintf("ns-%d", index%10), Name: fmt.Sprintf("web-%d", index),
				Object: fmt.Sprintf("Deployment/ns-%d/web-%d", index%10, index), Risk: index % 101, Exposed: index%7 == 0, State: StateOpen, FirstSeen: noon.AddDate(0, 0, -index%30), LastSeen: noon, Payload: []byte(`{}`),
			}
			if index%4 == 0 {
				item.State, item.ResolvedAt = StateResolved, noon.Add(-time.Hour)
			}
			if index%3 == 0 {
				item.Team = "store"
			}
			if err := tx.SaveFinding(item); err != nil {
				return err
			}
			if err := tx.exec(`INSERT INTO finding_periods (finding_id, opened_at, closed_at) VALUES (?, ?, ?)`, item.ID, millis(item.FirstSeen), nullMillis(item.ResolvedAt)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func selection(t testing.TB, input string) FindingQuery {
	t.Helper()
	parsed, err := query.Parse(FindingSchema, input)
	if err != nil {
		t.Fatalf("parse %q: %v", input, err)
	}
	return FindingQuery{Query: parsed, Access: Everything, Now: noon}
}

func count(t testing.TB, database *Store, selection FindingQuery) int {
	t.Helper()
	total, err := database.CountFindings(t.Context(), selection)
	if err != nil {
		t.Fatal(err)
	}
	return total
}

// Every field must produce SQL that runs, in every way that a person can use it.
func TestEveryFieldCanBeSearched(t *testing.T) {
	database := open(t, "")
	fill(t, database, 200)
	examples := map[query.Type][]string{
		query.Keyword:  {"a", "a*", `"none"`, "none", "(a OR b)"},
		query.Severity: {">=high", "critical", "[low TO high]", "none"},
		query.Number:   {"1", ">=0.5", "[1 TO 9]"},
		query.Bool:     {"yes", "no"},
		query.Time:     {"-7d", ">=2026-03-01", "2026-03-10", "[-7d TO now]", "<2026-03-10T12:00:00Z"},
		query.Moment:   {"-7d", "2026-03-09", "now"},
	}
	for _, field := range FindingSchema.Fields {
		for _, example := range examples[field.Type] {
			matching := count(t, database, selection(t, field.Name+":"+example))
			if rest := count(t, database, selection(t, "-"+field.Name+":"+example)); matching+rest != 200 {
				t.Errorf("%s:%s matches %d and its opposite %d of 200", field.Name, example, matching, rest)
			}
		}
	}
	for input, want := range map[string]int{"": 200, "state:resolved": 50, "privileged": 200, "web-19": 11, "closed:2026-03-10": 50, "open_at:now": 150, "opened:2026-03-10 -state:resolved": 3} {
		if got := count(t, database, selection(t, input)); got != want {
			t.Errorf("%q matches %d, want %d", input, got, want)
		}
	}
}

func TestFacetsAgreeWithTheList(t *testing.T) {
	database := open(t, "")
	fill(t, database, 500)
	base := selection(t, "severity:(critical OR high) -state:resolved")
	for _, field := range FindingSchema.Facets() {
		others := base
		others.Query = base.Query.Without(field.Name)
		counts, err := database.FindingFacet(t.Context(), others, field.Name)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range counts {
			chosen := base
			chosen.Query = base.Query.Only(field.Name, item.Value)
			if got := count(t, database, chosen); got != item.Count {
				t.Errorf("%s = %q shows %d but the list has %d (%s)", field.Name, item.Value, item.Count, got, chosen.Query)
			}
		}
	}
	severities, err := database.FindingFacet(t.Context(), selection(t, ""), "severity")
	if err != nil || len(severities) != 5 || severities[0].Value != "critical" || severities[4].Value != "info" {
		t.Errorf("severities = %v, %v", severities, err)
	}
}

func TestPagesNeverRepeatOrSkip(t *testing.T) {
	database := open(t, "")
	fill(t, database, 237)
	for _, field := range FindingSchema.Fields {
		if !field.Sort {
			continue
		}
		for _, ascending := range []bool{false, true} {
			seen := map[string]bool{}
			page := Page{Sort: field.Name, Ascending: ascending, Limit: 50}
			for {
				items, next, err := database.Findings(t.Context(), selection(t, ""), page)
				if err != nil {
					t.Fatalf("%s: %v", field.Name, err)
				}
				for _, item := range items {
					if seen[item.ID] {
						t.Fatalf("%s: %s is on two pages", field.Name, item.ID)
					}
					seen[item.ID] = true
				}
				if next == "" {
					break
				}
				page.After = next
			}
			if len(seen) != 237 {
				t.Errorf("sorting by %s shows %d of 237", field.Name, len(seen))
			}
		}
	}
	for _, cursor := range []string{"x", "e30", cursor{Sort: "risk"}.encode()} {
		if _, _, err := database.Findings(t.Context(), selection(t, ""), Page{After: cursor}); !errors.Is(err, ErrCursor) {
			t.Errorf("cursor %q: %v", cursor, err)
		}
	}
}

func TestAccessLimitsEveryRead(t *testing.T) {
	database := open(t, "")
	fill(t, database, 100)
	scoped := selection(t, "")
	scoped.Access = Access{Grants: []Grant{{Namespaces: []string{"ns-1"}}, {Namespaces: []string{"ns-2", "ns-3"}, Teams: []string{"store"}}}}
	want := 0
	all, _, err := database.Findings(t.Context(), selection(t, ""), Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range all {
		_, err := database.Finding(t.Context(), item.ID, scoped.Access)
		if allowed := scoped.Access.Allows(item.Namespace, item.Team); allowed != (err == nil) {
			t.Errorf("%s in %s: %v", item.ID, item.Namespace, err)
		} else if allowed {
			want++
		}
	}
	if got := count(t, database, scoped); got != want || want == 0 || want == 100 {
		t.Errorf("count = %d, want %d", got, want)
	}
	namespaces, err := database.FindingFacet(t.Context(), scoped, "namespace")
	if err != nil || slices.ContainsFunc(namespaces, func(item Count) bool { return !slices.Contains([]string{"ns-1", "ns-2", "ns-3"}, item.Value) }) {
		t.Errorf("namespaces = %v, %v", namespaces, err)
	}
	facts, err := database.FindingFacts(t.Context(), scoped, []string{"namespace"}, time.Time{})
	if err != nil || len(facts) != want {
		t.Errorf("facts = %d, %v, want %d", len(facts), err, want)
	}
	scoped.Access = Access{}
	if got := count(t, database, scoped); got != 0 {
		t.Errorf("no access shows %d findings", got)
	}
}

// raceDetector is set in race_test.go.
var raceDetector bool

func TestExplorerIsFastWithTenThousandFindings(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement")
	}
	database := open(t, t.TempDir())
	fill(t, database, 10000)
	base := selection(t, "-state:resolved severity:>=medium")
	started := time.Now()
	for _, field := range FindingSchema.Facets() {
		if _, err := database.FindingFacet(t.Context(), base, field.Name); err != nil {
			t.Fatal(err)
		}
	}
	facets := time.Since(started)
	started = time.Now()
	if _, _, err := database.Findings(t.Context(), base, Page{Limit: 50}); err != nil {
		t.Fatal(err)
	}
	list := time.Since(started)
	started = time.Now()
	if _, err := database.FindingFacts(t.Context(), base, []string{"severity"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("all facets %s, list %s, facts %s", facets, list, time.Since(started))
	// The race detector and shared runners are slower than the 300 ms target.
	if facets > 3*time.Second {
		t.Errorf("facets took %s", facets)
	}
}
