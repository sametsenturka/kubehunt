// Package connect brings findings to the systems where people already work: it
// streams changes to a SIEM, and opens and follows tickets.
package connect

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// The kinds of connection.
const (
	Splunk     = "splunk"
	Datadog    = "datadog"
	Elastic    = "elastic"
	HTTP       = "ocsf"
	File       = "file"
	Jira       = "jira"
	ServiceNow = "servicenow"
	GitHub     = "github"
)

// Kinds lists the kinds in the order of the form.
var Kinds = []string{Splunk, Datadog, Elastic, HTTP, File, Jira, ServiceNow, GitHub}

// Tickets reports whether connections of a kind open tickets instead of sending
// events.
func Tickets(kind string) bool { return kind == Jira || kind == ServiceNow || kind == GitHub }

// What one ticket is for.
const (
	PerFinding = "finding"
	PerCause   = "cause"
)

const (
	defaultStream   = "logs-kubehunt.finding-default"
	defaultLimit    = 20
	maxLimit        = 200
	defaultGitHub   = "https://api.github.com"
	defaultCloseRef = "Solution provided"
	incidents       = "incident"
)

// Sites are the regions of Datadog.
var Sites = []string{"datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ap2.datadoghq.com", "uk1.datadoghq.com", "ddog-gov.com", "us2.ddog-gov.com"}

// Config says how to reach a system and what it gets. Which fields it needs
// depends on the kind.
type Config struct {
	URL string `json:"url,omitempty"`
	// Secret refers to the token, the key, or the password.
	Secret   string `json:"secret,omitempty"`
	Username string `json:"username,omitempty"`

	// Site is the region of Datadog.
	Site string `json:"site,omitempty"`
	// Index is the index of Splunk, or the index or data stream of Elastic.
	Index string `json:"index,omitempty"`
	// File is a name in the export directory.
	File string `json:"file,omitempty"`
	// Snapshot also sends every open finding after each scan.
	Snapshot bool `json:"snapshot,omitempty"`
	// Signals also sends the signs of an attack in the audit logs.
	Signals bool `json:"signals,omitempty"`

	Project    string `json:"project,omitempty"`
	IssueType  string `json:"issue_type,omitempty"`
	Table      string `json:"table,omitempty"`
	Repository string `json:"repository,omitempty"`
	// Each is what one ticket is for: a finding or a root cause.
	Each string `json:"ticket_per,omitempty"`
	// Automatic opens tickets without a person.
	Automatic bool `json:"automatic,omitempty"`
	// Limit is the most tickets that KubeHunt opens by itself in 24 hours.
	Limit int `json:"daily_limit,omitempty"`
	// Close ends a ticket whose findings are resolved. Otherwise it only gets a
	// comment.
	Close     bool   `json:"close,omitempty"`
	CloseCode string `json:"close_code,omitempty"`

	// Evidence adds the values that prove a finding. They can show how a cluster
	// is configured.
	Evidence bool `json:"evidence,omitempty"`
}

// ParseConfig reads a stored or sent config, and refuses unknown fields.
func ParseConfig(data []byte) (Config, error) {
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, errors.New("the settings of the connection cannot be read")
	}
	return config, nil
}

// Target says where a connection leads, without a secret.
func (config Config) Target(kind string) string {
	switch kind {
	case Datadog:
		return config.Site
	case File:
		return config.File
	case Jira:
		return config.URL + " · " + config.Project
	case ServiceNow:
		return config.URL + " · " + config.Table
	case GitHub:
		return config.Repository
	}
	return config.URL
}

var (
	splunkIndex  = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,79}$`)
	elasticIndex = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,199}$`)
	fileName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.(json|jsonl|ndjson|log)$`)
	projectKey   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,39}$`)
	tableName    = regexp.MustCompile(`^[a-z][a-z0-9_]{1,79}$`)
	repository   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}/[A-Za-z0-9._-]{1,100}$`)
)

// Check explains what is wrong with a config, fills in defaults, and removes the
// fields that its kind does not use.
func (service *Service) Check(kind string, config Config) (Config, error) {
	clean := Config{Secret: strings.TrimSpace(config.Secret), Evidence: config.Evidence}
	if Tickets(kind) {
		clean.Each, clean.Automatic, clean.Limit, clean.Close = config.Each, config.Automatic, config.Limit, config.Close
		if clean.Each == "" {
			clean.Each = PerCause
		}
		if clean.Limit == 0 {
			clean.Limit = defaultLimit
		}
		if clean.Each != PerFinding && clean.Each != PerCause {
			return clean, errors.New("a ticket is for one finding or for one cause")
		}
		if clean.Limit < 1 || clean.Limit > maxLimit {
			return clean, fmt.Errorf("the limit of new tickets in a day is 1 to %d", maxLimit)
		}
	} else {
		clean.Snapshot, clean.Signals = config.Snapshot, config.Signals
	}
	address := func(suffix string) error {
		clean.URL = strings.TrimSuffix(strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(config.URL), "/"), suffix), "/")
		return notify.CheckAddress(clean.URL)
	}
	secret := func(what string) error {
		if err := service.Sender.Secrets.Check(clean.Secret); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	match := func(pattern *regexp.Regexp, value, problem string) error {
		if !pattern.MatchString(value) {
			return errors.New(problem)
		}
		return nil
	}
	user := func(what string) error {
		clean.Username = strings.TrimSpace(config.Username)
		if clean.Username == "" || len(clean.Username) > 200 || strings.ContainsAny(clean.Username, ":\r\n") {
			return fmt.Errorf("write %s", what)
		}
		return nil
	}
	switch kind {
	case Splunk:
		clean.Index = strings.TrimSpace(config.Index)
		if clean.Index != "" && !splunkIndex.MatchString(clean.Index) {
			return clean, errors.New("the index has only small letters, digits, _ and -")
		}
		return clean, cmp.Or(address(splunkPath), secret("token"))
	case Datadog:
		clean.Site = config.Site
		if clean.Site == "" {
			clean.Site = Sites[0]
		}
		if !slices.Contains(Sites, clean.Site) {
			return clean, fmt.Errorf("the site is one of: %s", strings.Join(Sites, ", "))
		}
		return clean, secret("API key")
	case Elastic:
		clean.Index = strings.TrimSpace(config.Index)
		if clean.Index == "" {
			clean.Index = defaultStream
		}
		return clean, cmp.Or(address("/_bulk"), match(elasticIndex, clean.Index, "the index has only small letters, digits, and the characters . _ -"), secret("API key"))
	case HTTP:
		clean.URL = strings.TrimSpace(config.URL)
		if err := notify.CheckAddress(clean.URL); err != nil || clean.Secret == "" {
			return clean, err
		}
		return clean, secret("token")
	case File:
		clean.Secret, clean.File = "", strings.TrimSpace(config.File)
		if service.Exports == "" {
			return clean, errors.New("the operator of KubeHunt has not allowed files yet. Start KubeHunt with --export-dir")
		}
		return clean, match(fileName, clean.File, "write a file name such as findings.jsonl, without a folder")
	case Jira:
		clean.Project, clean.IssueType = strings.ToUpper(strings.TrimSpace(config.Project)), strings.TrimSpace(config.IssueType)
		if clean.IssueType == "" {
			clean.IssueType = "Task"
		}
		if len(clean.IssueType) > 100 {
			return clean, errors.New("the name of the issue type is too long")
		}
		return clean, cmp.Or(address(""), user("the mail address of the account that owns the token"), match(projectKey, clean.Project, "write the key of the project, such as SEC"), secret("API token"))
	case ServiceNow:
		clean.Table, clean.CloseCode = strings.TrimSpace(config.Table), strings.TrimSpace(config.CloseCode)
		if clean.Table == "" {
			clean.Table = incidents
		}
		if clean.CloseCode == "" {
			clean.CloseCode = defaultCloseRef
		}
		if clean.Close && clean.Table != incidents {
			return clean, errors.New("KubeHunt knows the finished states of the table incident only. Turn off closing for other tables")
		}
		if len(clean.CloseCode) > 100 {
			return clean, errors.New("the close code is too long")
		}
		return clean, cmp.Or(address(""), user("the user name of the integration user"), match(tableName, clean.Table, "write the name of the table, such as incident"), secret("password"))
	case GitHub:
		if strings.TrimSpace(config.URL) == "" {
			config.URL = defaultGitHub
		}
		clean.Repository = strings.TrimSpace(config.Repository)
		return clean, cmp.Or(address(""), match(repository, clean.Repository, "write the repository as owner/name"), secret("token"))
	}
	return clean, fmt.Errorf("a connection is one of: %s", strings.Join(Kinds, ", "))
}

// ParseQuery reads the condition of a connection. It cannot use what changes
// while somebody works on a finding, because the system would then miss the end.
func ParseQuery(text string) (query.Query, error) {
	parsed, err := query.Parse(store.FindingSchema, text)
	if err != nil {
		return parsed, err
	}
	for _, field := range store.FindingSchema.Fields {
		if (field.Decision || field.Name == "state") && parsed.Mentions(field.Name) {
			return parsed, fmt.Errorf("the field %s changes with the work on a finding, so it cannot limit a connection", field.Name)
		}
	}
	return parsed, nil
}

func (service *Service) path(name string) string { return filepath.Join(service.Exports, name) }
