package entity

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

var severities = []domain.Severity{domain.SeverityInfo, domain.SeverityLow, domain.SeverityMedium, domain.SeverityHigh, domain.SeverityCritical}

func finding(id int, rule string, severity domain.Severity, risk int) *store.EntityFinding {
	return &store.EntityFinding{ID: fmt.Sprintf("%05d", id), Source: store.SourcePosture, Rule: rule, Severity: string(severity), Rank: severity.Rank(), Risk: risk}
}

func several(count int, severity domain.Severity, risk int) []*store.EntityFinding {
	var items []*store.EntityFinding
	for index := range count {
		items = append(items, finding(index, fmt.Sprint(severity, index), severity, risk))
	}
	return items
}

// TestScoreProperties tries random findings in a random order. Many share a
// cause but not the severity, which is where a naive sum gets lower.
func TestScoreProperties(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for round := range 3000 {
		var items []*store.EntityFinding
		critical := round%2 == 0
		before := 0
		for index := range random.IntN(40) {
			item := finding(index, fmt.Sprint(random.IntN(15)), severities[random.IntN(len(severities))], random.IntN(101))
			item.Muted = random.IntN(6) == 0
			items = append(items, item)
			score := Calculate(items, critical)
			if score.Value < before || score.Value > 100 || score.Unmuted < score.Value {
				t.Fatalf("round %d: %d after %d with %+v", round, score.Value, before, item)
			}
			before = score.Value
			points := score.Bonus
			for _, part := range score.Contributions {
				if part.Points < -1e-9 {
					t.Fatalf("a negative contribution: %+v", part)
				}
				points += part.Points
			}
			if math.Abs(points-float64(score.Value)) > 0.500001 {
				t.Fatalf("the parts add up to %v and not to %d", points, score.Value)
			}
		}
		want := fmt.Sprintf("%+v", plain(Calculate(items, critical)))
		random.Shuffle(len(items), func(left, right int) { items[left], items[right] = items[right], items[left] })
		if got := fmt.Sprintf("%+v", plain(Calculate(items, critical))); got != want {
			t.Fatalf("the order matters:\n%s\n%s", got, want)
		}
	}
}

// plain replaces the pointers and hides differences of the last binary digit.
func plain(score Score) []string {
	result := []string{fmt.Sprintf("%d %d %.6f", score.Value, score.Unmuted, score.Bonus)}
	for _, item := range score.Contributions {
		result = append(result, fmt.Sprintf("%s %d %.6f", item.ID, item.Count, item.Points))
	}
	return result
}

func TestManySmallFindingsStayBelowOneCritical(t *testing.T) {
	one := Calculate(several(1, domain.SeverityCritical, 70), false)
	many := Calculate(several(40, domain.SeverityLow, 40), false)
	if one.Value != 35 || many.Value != 24 {
		t.Errorf("one critical finding has %d, 40 low findings have %d", one.Value, many.Value)
	}
	if BandOf(many.Value).Name != "low" || BandOf(one.Value).Name != "medium" {
		t.Error("wrong bands")
	}
	if both := Calculate(append(several(40, domain.SeverityLow, 40), several(1, domain.SeverityCritical, 70)...), false); both.Value <= one.Value {
		t.Errorf("all together have %d", both.Value)
	}
}

func TestScoreParts(t *testing.T) {
	items := []*store.EntityFinding{finding(1, "A", domain.SeverityHigh, 60), finding(2, "A", domain.SeverityHigh, 80), finding(3, "B", domain.SeverityInfo, 50)}
	score := Calculate(items, false)
	// 1 - 0.6 × 0.95
	if score.Value != 43 || len(score.Contributions) != 2 || score.Contributions[0].ID != "00002" || score.Contributions[0].Count != 2 {
		t.Errorf("%+v", score)
	}
	if critical := Calculate(items, true); critical.Value != 52 || math.Abs(critical.Bonus-8.6) > 1e-9 {
		t.Errorf("%+v", critical)
	}
	items[1].Muted = true
	if score = Calculate(items, false); score.Value != 34 || score.Unmuted != 43 || score.Muted != 1 || score.Findings != 2 {
		t.Errorf("%+v", score)
	}
	if empty := Calculate(nil, true); empty.Value != 0 || BandOf(0).Name != "low" || BandOf(75).Name != "critical" || BandOf(50).Name != "high" {
		t.Errorf("%+v", empty)
	}
	packages := []*store.EntityFinding{{ID: "1", Source: store.SourceVulnerability, Rule: "CVE-1", Object: "web", Package: "ssl", Rank: 4, Risk: 50}, {ID: "2", Source: store.SourceVulnerability, Rule: "CVE-2", Object: "web", Package: "ssl", Rank: 4, Risk: 50}, {ID: "3", Source: store.SourceVulnerability, Rule: "CVE-2", Object: "api", Package: "ssl", Rank: 4, Risk: 50}}
	if score := Calculate(packages, false); len(score.Contributions) != 2 {
		t.Errorf("one update of a package is one cause in each image: %+v", score.Contributions)
	}
}
