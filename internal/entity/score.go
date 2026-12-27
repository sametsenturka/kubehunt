// Package entity adds up findings on the workloads, identities, namespaces,
// images, and nodes of a cluster, and suggests which of them are critical.
package entity

import (
	"cmp"
	"math"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Model identifies the formula. Change it when any score can change.
const Model = "kubehunt-entity/v1"

const (
	weight         = 0.5
	infoWeight     = 0.1
	criticalFactor = 1.2
)

// ceilings limit what all findings up to a severity can add up to. Without them,
// many small findings would weigh more than a critical one.
var ceilings = [...]float64{1: 0.10, 2: 0.24, 3: 0.49, 4: 1, 5: 1}

// Band is a range of scores.
type Band struct {
	Name  string
	Label string
	Low   int
	High  int
}

// Bands lists the ranges, the worst first.
var Bands = []Band{
	{string(domain.SeverityCritical), "Critical", 75, 100},
	{string(domain.SeverityHigh), "High", 50, 74},
	{string(domain.SeverityMedium), "Medium", 25, 49},
	{string(domain.SeverityLow), "Low", 0, 24},
}

// BandOf returns the band of a score.
func BandOf(score int) Band {
	return Bands[slices.IndexFunc(Bands, func(band Band) bool { return score >= band.Low })]
}

// Contribution is what one root cause adds to a score.
type Contribution struct {
	// Finding is the riskiest one with this cause. The others add nothing.
	*store.EntityFinding
	Count  int
	Points float64

	impact float64
	rank   int
}

// Score is the risk of an entity and how it came about.
type Score struct {
	Value int
	// Unmuted is the score if no finding were muted.
	Unmuted       int
	Contributions []Contribution
	// Bonus is what the entity gets for being critical.
	Bonus    float64
	Findings int
	Muted    int
}

// cause is the same for findings that one fix ends.
func cause(item *store.EntityFinding) [3]string {
	if item.Source == store.SourceVulnerability {
		return [3]string{item.Source, item.Object, item.Package}
	}
	return [3]string{item.Source, item.Rule}
}

func impact(item *store.EntityFinding) float64 {
	share := weight
	if item.Rank <= domain.SeverityInfo.Rank() {
		share = infoWeight
	}
	return float64(min(max(item.Risk, 0), 100)) * share / 100
}

// sum keeps for each severity what is left of 1 after its findings.
type sum [len(ceilings)]float64

func newSum() sum {
	var left sum
	for index := range left {
		left[index] = 1
	}
	return left
}

func (left *sum) add(rank int, impact float64) { left[rank] *= 1 - impact }

func (left *sum) total() float64 {
	total := 0.0
	for rank := 1; rank < len(left); rank++ {
		total = min(ceilings[rank], 1-(1-total)*left[rank])
	}
	return total
}

// Calculate adds up the findings on an entity. Another finding never lowers the
// score, and the order of the findings does not matter.
func Calculate(findings []*store.EntityFinding, critical bool) Score {
	var result Score
	for _, item := range findings {
		if item.Muted {
			result.Muted++
		} else {
			result.Findings++
		}
	}
	var points float64
	result.Contributions, points = contributions(findings, false)
	total := finish(points, critical)
	result.Value, result.Bonus = round(total), total-points
	result.Unmuted = result.Value
	if result.Muted > 0 {
		_, points := contributions(findings, true)
		result.Unmuted = round(finish(points, critical))
	}
	return result
}

func finish(points float64, critical bool) float64 {
	if critical {
		return min(100, points*criticalFactor)
	}
	return points
}

func round(points float64) int { return int(math.Round(points)) }

func contributions(findings []*store.EntityFinding, muted bool) ([]Contribution, float64) {
	causes := map[[3]string]int{}
	var items []Contribution
	for _, finding := range findings {
		if finding.Muted && !muted {
			continue
		}
		key, value, rank := cause(finding), impact(finding), min(max(finding.Rank, 1), len(ceilings)-1)
		index, known := causes[key]
		if !known {
			causes[key] = len(items)
			items = append(items, Contribution{EntityFinding: finding, Count: 1, impact: value, rank: rank})
			continue
		}
		item := &items[index]
		item.Count++
		if cmp.Or(cmp.Compare(rank, item.EntityFinding.Rank), cmp.Compare(value, impact(item.EntityFinding)), cmp.Compare(item.ID, finding.ID)) > 0 {
			item.EntityFinding = finding
		}
		// Each is the highest of all findings with the cause. Otherwise a finding
		// that replaces another one could lower the score.
		item.impact, item.rank = max(item.impact, value), max(item.rank, rank)
	}
	slices.SortFunc(items, func(left, right Contribution) int {
		return cmp.Or(cmp.Compare(right.rank, left.rank), cmp.Compare(right.impact, left.impact), cmp.Compare(left.ID, right.ID))
	})
	left, before := newSum(), 0.0
	for index := range items {
		left.add(items[index].rank, items[index].impact)
		total := left.total() * 100
		items[index].Points, before = total-before, total
	}
	slices.SortStableFunc(items, func(left, right Contribution) int { return cmp.Compare(right.Points, left.Points) })
	return items, before
}
