package work

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// When the clock of a target starts.
const (
	StartSeen = "first_seen"
	StartFix  = "fix_published"

	policySetting  = "target_policy"
	longestTarget  = 3650
	soonShare      = 5 // The last fifth of the time counts as due soon.
	policyRowLimit = 50
)

// Target is one row of the policy. The first row that matches a finding decides.
type Target struct {
	Severity string `json:"severity"`
	// Query narrows the row further. An empty one covers the whole severity.
	Query string `json:"query"`
	Days  int    `json:"days"`
	Start string `json:"start"`
}

// DefaultPolicy gives known exploited vulnerabilities less time.
var DefaultPolicy = []Target{
	{"critical", "exploited:yes", 3, StartSeen}, {"critical", "", 7, StartSeen},
	{"high", "exploited:yes", 14, StartSeen}, {"high", "", 30, StartSeen},
	{"medium", "exploited:yes", 30, StartSeen}, {"medium", "", 90, StartSeen},
	{"low", "exploited:yes", 90, StartSeen}, {"low", "", 180, StartSeen},
}

// CheckPolicy explains what is wrong with a policy.
func CheckPolicy(policy []Target) error {
	if len(policy) > policyRowLimit {
		return invalid("The policy can have at most %d rows.", policyRowLimit)
	}
	for index, row := range policy {
		switch {
		case !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, row.Severity):
			return invalid("Row %d needs a severity.", index+1)
		case row.Days < 1 || row.Days > longestTarget:
			return invalid("Row %d needs a number of days between 1 and %d.", index+1, longestTarget)
		case row.Start != StartSeen && row.Start != StartFix:
			return invalid("Row %d needs a start: when the finding was first seen, or when a fix was published.", index+1)
		}
		if _, err := parseCondition(row.Query); err != nil {
			return invalid("Row %d: %s", index+1, err)
		}
	}
	return nil
}

// Policy returns the rows in force.
func Policy(ctx context.Context, database *store.Store) ([]Target, error) {
	policy := DefaultPolicy
	var stored []Target
	if err := database.Setting(ctx, policySetting, &stored); err != nil || stored == nil {
		return policy, err
	}
	return stored, nil
}

// SetPolicy stores the policy and recalculates every open finding. Resolved
// findings keep the target that they had.
func SetPolicy(tx *store.Tx, policy []Target) error {
	if err := CheckPolicy(policy); err != nil {
		return err
	}
	if policy == nil {
		policy = []Target{}
	}
	if err := tx.SetSetting(policySetting, policy); err != nil {
		return err
	}
	return Refresh(tx)
}

// clock holds the target rows and the findings that each query matches.
type clock struct {
	policy  []Target
	matches []map[string]bool
	now     time.Time
}

func newClock(tx *store.Tx, selection store.FindingQuery) (clock, error) {
	result := clock{policy: DefaultPolicy, now: tx.Now}
	var stored []Target
	if err := tx.Setting(policySetting, &stored); err != nil {
		return result, err
	}
	if stored != nil {
		result.policy = stored
	}
	known := map[string]map[string]bool{}
	for _, row := range result.policy {
		if row.Query == "" {
			result.matches = append(result.matches, nil)
			continue
		}
		if known[row.Query] == nil {
			known[row.Query] = map[string]bool{}
			parsed, err := parseCondition(row.Query)
			if err != nil {
				return result, err
			}
			selected := selection
			selected.Query = parsed
			ids, err := tx.MatchFindings(selected)
			if err != nil {
				return result, err
			}
			for _, id := range ids {
				known[row.Query][id] = true
			}
		}
		result.matches = append(result.matches, known[row.Query])
	}
	return result, nil
}

func (clock clock) row(item *store.WorkFinding) *Target {
	for index := range clock.policy {
		row := &clock.policy[index]
		if row.Severity == item.Severity && (clock.matches[index] == nil || clock.matches[index][item.ID]) {
			return row
		}
	}
	return nil
}

// set calculates the due date from the stored times, so that the same input
// always gives the same date. days comes from an automation rule, or is 0.
func (clock clock) set(item *store.WorkFinding, person store.Decision, days int) {
	item.DueAt, item.SoonAt, item.DueState, item.DueLeft = time.Time{}, time.Time{}, store.DueNone, 0
	var due, start time.Time
	if person.Value != "" && person.Rule == 0 {
		due, _ = time.Parse(time.RFC3339, person.Value)
		start = person.At
	} else {
		start = item.OpenedAt
		if row := clock.row(item); days == 0 && row != nil {
			days = row.Days
			if row.Start == StartFix {
				if item.FixAt.IsZero() {
					item.DueState = store.DueWaiting
					return
				}
				if item.FixAt.After(start) {
					start = item.FixAt
				}
			}
		}
		if days == 0 {
			return
		}
		due = start.Add(time.Duration(days)*day + item.Paused)
	}
	if item.Muted {
		from := item.MutedAt
		if from.Before(start) {
			from = start
		}
		item.DueState, item.DueLeft = store.DuePaused, due.Sub(from).Truncate(time.Millisecond)
		return
	}
	item.DueAt = due
	item.SoonAt = due.Add(-(due.Sub(start) - item.Paused) / soonShare).Truncate(time.Millisecond)
	switch {
	case clock.now.After(due):
		item.DueState = store.DueLate
	case !clock.now.Before(item.SoonAt):
		item.DueState = store.DueSoon
	default:
		item.DueState = store.DueOnTime
	}
}

// Compliance is the share of findings that were fixed on time.
type Compliance struct {
	// OnTime and Late count the findings that were resolved in the period.
	OnTime, Late int
	// Overdue counts the open findings past their due date.
	Overdue int
}

// Total is the number that the rate is a share of.
func (compliance Compliance) Total() int {
	return compliance.OnTime + compliance.Late + compliance.Overdue
}

// Rate is a percentage. It is unknown when nothing was due.
func (compliance Compliance) Rate() (float64, bool) {
	if compliance.Total() == 0 {
		return 0, false
	}
	return 100 * float64(compliance.OnTime) / float64(compliance.Total()), true
}

// Measure counts the periods that ended after from and not after until, and
// those that were open and overdue at until.
func Measure(facts []store.TargetFact, from, until time.Time) Compliance {
	var result Compliance
	for _, fact := range facts {
		switch {
		case fact.Opened.After(until):
		case fact.Closed.IsZero() || fact.Closed.After(until):
			if fact.Due.Before(until) {
				result.Overdue++
			}
		case !fact.Closed.After(from):
		case fact.Closed.After(fact.Due):
			result.Late++
		default:
			result.OnTime++
		}
	}
	return result
}

// Budget says how much of the allowed failures is left, in percent, and how
// fast it is used. A burn rate of 1 uses it up exactly at the end of the window.
type Budget struct {
	Status, Left, Burn float64
	// Known is false when nothing was due.
	Known bool
	// Strict is set for a goal of 100%, which allows no failure at all.
	Strict bool
}

// Remaining calculates 100 × (status − goal) / (100 − goal).
func Remaining(status, goal float64) (left float64, strict bool) {
	if goal >= 100 {
		if status >= 100 {
			return 100, true
		}
		return 0, true
	}
	return 100 * (status - goal) / (100 - goal), false
}

// Judge measures a goal at one time. The burn rate looks at the last seventh of
// the window, and at least one day.
func Judge(facts []store.TargetFact, goal float64, days int, at time.Time) Budget {
	var result Budget
	result.Status, result.Known = Measure(facts, at.AddDate(0, 0, -days), at).Rate()
	if !result.Known {
		return result
	}
	result.Left, result.Strict = Remaining(result.Status, goal)
	recent := max(1, int(math.Round(float64(days)/7)))
	if status, known := Measure(facts, at.AddDate(0, 0, -recent), at).Rate(); known && !result.Strict {
		result.Burn = (100 - status) / (100 - goal)
	}
	return result
}

// CheckGoal explains what is wrong with a goal.
func CheckGoal(goal store.Goal) error {
	if goal.Name == "" || len(goal.Name) > 100 {
		return invalid("Give the goal a name with up to 100 characters.")
	}
	if !(goal.Goal >= 1 && goal.Goal <= 100) {
		return invalid("The goal must be between 1 and 100 percent.")
	}
	if !slices.Contains([]int{7, 30, 90}, goal.Days) {
		return invalid("The window must be 7, 30, or 90 days.")
	}
	_, err := query.Parse(store.FindingSchema, goal.Query)
	return err
}
