// Package gate decides if a change may go in. It compares a scan with the
// accepted state, and applies the rules of a policy file.
package gate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// The modes of a policy.
const (
	// Enforce lets the gate fail.
	Enforce = "enforce"
	// Observe only says what the gate would do.
	Observe = "observe"
)

const (
	maxPolicyBytes = 1 << 20
	// warningDays is how long before its end an exception gives a warning.
	warningDays = 14
)

// Policy is the content of a policy file.
type Policy struct {
	Version    int         `yaml:"version"`
	Mode       string      `yaml:"mode"`
	Rules      []Rule      `yaml:"rules"`
	Exceptions []Exception `yaml:"exceptions"`
	// AcceptedGaps names what a scan may leave out.
	AcceptedGaps []AcceptedGap `yaml:"accepted_gaps"`
}

// Rule blocks the findings that fit all of its conditions.
type Rule struct {
	Name string `yaml:"name" json:"name"`
	// NewOnly leaves out what the baseline has.
	NewOnly bool `yaml:"new_only" json:"newOnly"`
	// Severity blocks this severity and everything above.
	Severity string `yaml:"severity" json:"severity,omitempty"`
	Query    string `yaml:"query" json:"query,omitempty"`

	query query.Query
}

// Period is the reason and the last day of an exception.
type Period struct {
	Reason  string `yaml:"reason" json:"reason"`
	Expires string `yaml:"expires" json:"expires"`

	end time.Time
}

// Exception lets one known problem through.
type Exception struct {
	ID       string `yaml:"id" json:"id"`
	Resource string `yaml:"resource" json:"resource"`
	Period   `yaml:",inline"`
}

// AcceptedGap lets a scan pass that could not check an area.
type AcceptedGap struct {
	Area   string `yaml:"area" json:"area"`
	Period `yaml:",inline"`
}

// fields are the ones that a report has. The others exist only in the history of
// the web console, and a rule with them would never match.
var fields = []string{"severity", "source", "category", "kind", "namespace", "name", "object", "rule", "title", "exposed", "exploited", "fix", "image", "package", "risk", "cvss", "epss"}

// ReadPolicy checks everything, so that a typing error cannot open the gate.
func ReadPolicy(data []byte) (Policy, error) {
	if len(data) > maxPolicyBytes {
		return Policy{}, fmt.Errorf("the policy is larger than %d KB", maxPolicyBytes>>10)
	}
	var policy Policy
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&policy); errors.Is(err, io.EOF) {
		return Policy{}, errors.New("the policy is empty")
	} else if err != nil {
		return Policy{}, fmt.Errorf("read the policy: %w", err)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("the policy file has a second document")
	}
	var problems []error
	problem := func(format string, values ...any) { problems = append(problems, fmt.Errorf(format, values...)) }
	if policy.Version != 1 {
		problem("version must be 1")
	}
	if policy.Mode == "" {
		policy.Mode = Enforce
	} else if policy.Mode != Enforce && policy.Mode != Observe {
		problem("mode must be %s or %s, not %q", Enforce, Observe, policy.Mode)
	}
	if len(policy.Rules) == 0 {
		problem("the policy has no rule, so it would let everything through")
	}
	names := map[string]bool{}
	for index := range policy.Rules {
		rule := &policy.Rules[index]
		place := fmt.Sprintf("rule %d", index+1)
		if rule.Name = strings.TrimSpace(rule.Name); rule.Name == "" {
			problem("%s has no name", place)
		} else {
			place = fmt.Sprintf("rule %q", rule.Name)
		}
		if names[rule.Name] {
			problem("%s exists twice", place)
		}
		names[rule.Name] = true
		if rule.Severity == "" && strings.TrimSpace(rule.Query) == "" {
			problem("%s needs a severity or a query", place)
		}
		if rule.Severity != "" && !slices.Contains([]string{"info", "low", "medium", "high", "critical"}, rule.Severity) {
			problem("%s: severity must be info, low, medium, high, or critical, not %q", place, rule.Severity)
		}
		parsed, err := query.Parse(store.FindingSchema, rule.Query)
		if err != nil {
			problem("%s: %w", place, err)
			continue
		}
		for _, field := range store.FindingSchema.Fields {
			if parsed.Mentions(field.Name) && !slices.Contains(fields, field.Name) {
				problem("%s: a report has no field %s; use one of %s", place, field.Name, strings.Join(fields, ", "))
			}
		}
		rule.query = parsed
	}
	for index := range policy.Exceptions {
		item := &policy.Exceptions[index]
		place := fmt.Sprintf("exception %d", index+1)
		if item.ID == "" || item.Resource == "" {
			problem("%s needs an id and a resource", place)
		}
		if strings.Trim(item.ID+item.Resource, "*") == "" {
			problem("%s would let everything through", place)
		}
		if err := item.check(); err != nil {
			problem("%s: %w", place, err)
		}
	}
	for index := range policy.AcceptedGaps {
		item := &policy.AcceptedGaps[index]
		place := fmt.Sprintf("accepted gap %d", index+1)
		if strings.Trim(item.Area, "*") == "" {
			problem("%s needs an area, such as image:registry.example.com/tools/*", place)
		}
		if err := item.check(); err != nil {
			problem("%s: %w", place, err)
		}
	}
	if err := errors.Join(problems...); err != nil {
		return Policy{}, fmt.Errorf("the policy is not valid:\n%w", err)
	}
	return policy, nil
}

func (period *Period) check() error {
	if period.Reason = strings.TrimSpace(period.Reason); period.Reason == "" {
		return errors.New("a reason is missing")
	}
	day, err := time.Parse(time.DateOnly, period.Expires)
	if err != nil {
		return errors.New("expires must be a date such as 2027-03-31")
	}
	period.end = day.AddDate(0, 0, 1)
	return nil
}

// expired is true from the day after the last one, in UTC.
func (period Period) expired(now time.Time) bool { return !now.Before(period.end) }

func (period Period) ending(now time.Time) bool {
	return !period.expired(now) && !now.Before(period.end.AddDate(0, 0, -warningDays))
}

// fits compares a name with a pattern in which * stands for any text.
func fits(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(name, part)
		if index < 0 {
			return false
		}
		name = name[index+len(part):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}

func atLeast(finding store.Finding, severity string) bool {
	return severity == "" || finding.SeverityRank >= domain.Severity(severity).Rank()
}
