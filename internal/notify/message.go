package notify

import (
	"fmt"
	"strings"
	"time"
)

// Listed is how many findings a message names. It gives the number of the rest.
const Listed = 10

// The kinds of a message.
const (
	KindAlarm     = "alarm"
	KindWarning   = "warning"
	KindNoData    = "no_data"
	KindRecovered = "recovered"
	KindSummary   = "summary"
	KindTest      = "test"
	KindReport    = "report"
)

// Message is one event for every channel of a monitor. It never contains
// evidence, because messages leave KubeHunt.
type Message struct {
	// ID is the same for every attempt, so a target can drop a repetition.
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Repeat is set for a reminder of a state that did not change.
	Repeat  bool   `json:"repeat,omitempty"`
	Monitor string `json:"monitor"`
	// Problems names what other systems keep open until the recovery.
	Problems []string  `json:"problems"`
	Summary  string    `json:"summary"`
	Note     string    `json:"note,omitempty"`
	At       time.Time `json:"at"`
	URL      string    `json:"url,omitempty"`
	Value    *float64  `json:"value,omitempty"`
	Total    int       `json:"total"`
	Findings []Finding `json:"findings"`
	// List is the address of all findings behind the message.
	List string `json:"list_url,omitempty"`
	// To replaces the recipients of an email channel, and File goes with the
	// message. Only email can carry a report.
	To   []string    `json:"to,omitempty"`
	File *Attachment `json:"file,omitempty"`
}

// Attachment names a stored file.
type Attachment struct {
	Stored string `json:"stored"`
	Name   string `json:"name"`
	Type   string `json:"type"`
}

// Finding is what a message says about a finding.
type Finding struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Cluster  string `json:"cluster"`
	Object   string `json:"object"`
	Team     string `json:"team,omitempty"`
	URL      string `json:"url,omitempty"`
}

var kindNames = map[string]string{KindAlarm: "Alarm", KindWarning: "Warning", KindNoData: "No data", KindRecovered: "Recovered", KindSummary: "First scan", KindTest: "Test", KindReport: "Report"}

// KindName is the name of a kind for a person.
func KindName(kind string) string { return kindNames[kind] }

// Title is the first line of a message.
func (message Message) Title() string {
	start := KindName(message.Kind)
	if message.Repeat {
		start = "Reminder, " + strings.ToLower(start)
	}
	return start + ": " + oneLine(message.Monitor)
}

// rest says how many findings the message does not name.
func (message Message) rest() string {
	if more := message.Total - len(message.Findings); more > 0 && len(message.Findings) > 0 {
		return fmt.Sprintf("and %d more", more)
	}
	return ""
}

func (finding Finding) where() string {
	text := oneLine(finding.Object)
	if finding.Cluster != "" {
		text += " in " + oneLine(finding.Cluster)
	}
	if finding.Team != "" {
		text += ", team " + oneLine(finding.Team)
	}
	return text
}

func oneLine(text string) string { return strings.Join(strings.Fields(text), " ") }

func shorten(text string, size int) string {
	letters := []rune(text)
	if len(letters) <= size {
		return text
	}
	return string(letters[:size-1]) + "…"
}
