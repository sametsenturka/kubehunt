package detect

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// Policy is an audit policy with what the rules need.
//
//go:embed policy.yaml
var Policy []byte

// How a rule decides.
const (
	// MethodMatch reports every event that fits.
	MethodMatch = "match"
	// MethodThreshold reports an identity that does something often.
	MethodThreshold = "threshold"
	// MethodNew reports what did not happen in the past weeks.
	MethodNew = "new_value"
)

const (
	// Learning is the time that a rule for new values only watches.
	Learning = 14 * 24 * time.Hour
	// Window joins the events of one rule and identity to one signal.
	Window = time.Hour
	// Kept is the number of events that a signal shows.
	Kept = 100

	anonymous      = "system:anonymous"
	serviceAccount = "system:serviceaccount:"
)

// Rule finds one sign of an attack.
type Rule struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	Severity  domain.Severity `json:"severity"`
	Method    string          `json:"method"`
	Technique string          `json:"technique"`
	About     string          `json:"description"`
	// Response says what to do.
	Response string `json:"response"`
	// Limit and Within belong to a threshold.
	Limit  int           `json:"threshold,omitempty"`
	Within time.Duration `json:"-"`
	Period string        `json:"within,omitempty"`
	// needs is the kind of object whose content the rule reads.
	needs string
	// find reports whether an event fits. The value is what counts as different
	// or new, and the detail explains the event.
	find func(Event) (value, detail string, found bool)
	// again reports a repeated change of the same object only if its value is new.
	again bool
}

// Rules lists the detections in the order of their IDs.
var Rules = []Rule{
	{
		ID: "KDET-001", Title: "Anonymous request succeeded", Severity: domain.SeverityHigh, Method: MethodMatch, Technique: "T1078.001",
		About:    "Somebody without an identity got an answer from the API server. The health and version addresses, and the public information for new nodes, do not count.",
		Response: "Look at what the request read or changed. Remove the role binding of system:anonymous or system:unauthenticated, or turn off anonymous requests with --anonymous-auth=false.",
		find: func(event Event) (string, string, bool) {
			if event.User != anonymous || !event.succeeded() || harmless(event) {
				return "", "", false
			}
			return "", "Read or changed " + event.target() + " without signing in", true
		},
	},
	{
		ID: "KDET-002", Title: "Command or shell in a pod", Severity: domain.SeverityMedium, Method: MethodMatch, Technique: "T1609",
		About:    "Somebody ran a command in a running container, attached to it, or added a debug container. The API server writes the event when the session ends.",
		Response: "Ask the person if they did this and why. If nobody knows, isolate the pod with a NetworkPolicy, keep it for the investigation, and rotate the credentials that it can read.",
		find: func(event Event) (string, string, bool) {
			if event.Resource != "pods" || !event.succeeded() || !slices.Contains([]string{"exec", "attach", "ephemeralcontainers"}, event.Subresource) || event.Subresource == "ephemeralcontainers" && !event.writes() {
				return "", "", false
			}
			return "", map[string]string{"exec": "Ran a command in the pod ", "attach": "Attached to the pod ", "ephemeralcontainers": "Added a debug container to the pod "}[event.Subresource] + event.Where(), true
		},
	},
	{
		ID: "KDET-003", Title: "Many Secrets read in a short time", Severity: domain.SeverityHigh, Method: MethodThreshold, Technique: "T1552.007", Limit: 20, Within: 5 * time.Minute, Period: "5m",
		About:    "One identity read 20 different Secrets within five minutes. A list counts as one, because the audit log does not say how many Secrets were in it.",
		Response: "Find out what uses this identity. If the requests are not from your own tool, revoke its token, and rotate the Secrets that it read.",
		find: func(event Event) (string, string, bool) {
			return event.Where() + "/" + event.Verb[:1], "Read the Secret " + event.Where(), readsSecrets(event)
		},
	},
	{
		ID: "KDET-004", Title: "Identity reads Secrets for the first time", Severity: domain.SeverityMedium, Method: MethodNew, Technique: "T1552.007",
		About:    "An identity read a Secret, and it had not done so in the past 30 days.",
		Response: "Check if a new version of the workload needs the Secret. If not, look for a stolen token, and limit the role to the Secrets that the workload uses.",
		find: func(event Event) (string, string, bool) {
			return event.User, "Read " + event.target(), readsSecrets(event)
		},
	},
	{
		ID: "KDET-005", Title: "cluster-admin granted", Severity: domain.SeverityHigh, Method: MethodMatch, Technique: "T1098.006", needs: "bindings", again: true,
		About:    "Somebody created or changed a binding to the role cluster-admin. A repeated change with the same subjects does not count.",
		Response: "Check if the change was planned. If not, delete the binding, and look at everything that the person and the new administrators did since.",
		find: func(event Event) (string, string, bool) {
			if !isBinding(event.Resource) || !event.succeeded() || !event.facts.admin {
				return "", "", false
			}
			to := strings.Join(event.facts.subjects, ", ")
			if to == "" {
				to = "nobody yet"
			}
			return event.Resource + "/" + event.Where() + "=" + to, fmt.Sprintf("Granted cluster-admin with %s to %s", event.Where(), to), true
		},
	},
	{
		ID: "KDET-006", Title: "New use of service account tokens", Severity: domain.SeverityMedium, Method: MethodNew, Technique: "T1528",
		About:    "An identity asked for a token of a service account for which it had not asked in the past 30 days.",
		Response: "Check if a person or a tool of yours needs the token. Otherwise delete the service account or the pod to which the token is bound, because a token cannot be revoked on its own.",
		find: func(event Event) (string, string, bool) {
			return event.User + " " + event.Where(), "Got a token of the service account " + event.Where(), event.Resource == "serviceaccounts" && event.Subresource == "token" && event.Verb == "create" && event.succeeded()
		},
	},
	{
		ID: "KDET-007", Title: "Pod with access to its node", Severity: domain.SeverityHigh, Method: MethodMatch, Technique: "T1610", needs: "pods", again: true,
		About:    "Somebody created a pod or a workload that is privileged or uses the processes, the network, or the files of its node. A repeated change with the same settings does not count.",
		Response: "Check who created it and what it runs. If nobody knows it, delete it, and treat the node on which it ran as compromised. Pod Security Admission can refuse such pods.",
		find: func(event Event) (string, string, bool) {
			if !isWorkload(event.Resource) || event.Subresource != "" || !event.succeeded() || len(event.facts.host) == 0 {
				return "", "", false
			}
			how := strings.Join(event.facts.host, ", ")
			return event.Resource + "/" + event.Where() + "=" + how, fmt.Sprintf("%s %s has: %s", workloads[event.Resource], event.Where(), how), true
		},
	},
	{
		ID: "KDET-008", Title: "New workload in kube-system", Severity: domain.SeverityMedium, Method: MethodNew, Technique: "T1610",
		About:    "Somebody created a workload in the namespace kube-system that did not exist in the past 30 days. Attackers hide there, because few people look.",
		Response: "Check if it belongs to an add-on that you installed. If not, delete it, and find out who can write to kube-system.",
		find: func(event Event) (string, string, bool) {
			return event.Resource + "/" + event.Name, fmt.Sprintf("Created the %s %s", workloads[event.Resource], event.Where()), event.Namespace == "kube-system" && isWorkload(event.Resource) && event.Subresource == "" && event.Verb == "create" && event.succeeded()
		},
	},
	{
		ID: "KDET-009", Title: "Many refused requests", Severity: domain.SeverityMedium, Method: MethodThreshold, Technique: "T1613", Limit: 50, Within: 10 * time.Minute, Period: "10m",
		About:    "The API server refused 50 requests of one identity within ten minutes. Somebody may try out what it can do.",
		Response: "Look at what was refused. A broken role gives the same requests again and again, and an attacker tries many different ones.",
		find: func(event Event) (string, string, bool) {
			return event.ID, "Was refused: " + event.Verb + " " + event.target(), event.Code == 403
		},
	},
	{
		ID: "KDET-010", Title: "Events or admission checks deleted", Severity: domain.SeverityHigh, Method: MethodMatch, Technique: "T1685",
		About:    "Somebody deleted events, an admission webhook, or an admission policy. Attackers do this to stay unseen.",
		Response: "Ask the person why. Restore the webhook or the policy, and look at what was created while it was missing.",
		find: func(event Event) (string, string, bool) {
			return "", "Deleted " + event.target(), event.succeeded() && (event.Verb == "delete" || event.Verb == "deletecollection") && slices.Contains([]string{"events", "validatingwebhookconfigurations", "mutatingwebhookconfigurations", "validatingadmissionpolicies", "validatingadmissionpolicybindings", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings"}, event.Resource)
		},
	},
	{
		ID: "KDET-011", Title: "Service account used from the Internet", Severity: domain.SeverityHigh, Method: MethodNew, Technique: "T1528",
		About:    "A service account sent a request from a public address from which it had not sent one in the past 30 days. Its token may have left the cluster. Requests from other private networks are not found, because KubeHunt cannot tell them from the cluster.",
		Response: "Check if a pipeline of yours uses the token. If not, delete the service account, and look at everything that it did from this address.",
		find: func(event Event) (string, string, bool) {
			return event.User + " " + event.Address, "Sent a request from " + event.Address, strings.HasPrefix(event.User, serviceAccount) && event.succeeded() && public(event.Address)
		},
	},
	{
		ID: "KDET-012", Title: "New CronJob", Severity: domain.SeverityMedium, Method: MethodNew, Technique: "T1053.007",
		About:    "An identity created a CronJob that did not exist in the past 30 days. A CronJob starts again on its own, so attackers use it to stay in a cluster.",
		Response: "Check if it belongs to a release of yours. If not, look at its image and its command, and delete it together with its jobs.",
		find: func(event Event) (string, string, bool) {
			return event.User + " " + event.Where(), "Created the CronJob " + event.Where(), event.Resource == "cronjobs" && event.Subresource == "" && event.Verb == "create" && event.succeeded()
		},
	},
}

// FindRule returns nil for an unknown ID.
func FindRule(id string) *Rule {
	index := slices.IndexFunc(Rules, func(rule Rule) bool { return rule.ID == id })
	if index < 0 {
		return nil
	}
	return &Rules[index]
}

// Sees reports whether the events of a log have what the rule needs.
func (rule Rule) Sees(blind []string) bool {
	return rule.needs == "" || !slices.Contains(blind, rule.needs)
}

// succeeded is false for a trial run, which changes nothing.
func (event Event) succeeded() bool {
	return event.Code >= 100 && event.Code < 400 && !(event.facts.dry && event.writes())
}

func (event Event) writes() bool {
	return slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection"}, event.Verb)
}

func (event Event) target() string {
	if where := event.Where(); event.Resource != "" && where != "" {
		return event.What() + " " + where
	}
	return event.What()
}

func harmless(event Event) bool {
	if event.Resource == "" {
		return slices.Contains([]string{"/healthz", "/livez", "/readyz", "/version"}, "/"+strings.Split(strings.Trim(event.Path, "/"), "/")[0])
	}
	return event.Resource == "configmaps" && event.Namespace == "kube-public" && event.Name == "cluster-info" && !event.writes()
}

func readsSecrets(event Event) bool {
	return event.Resource == "secrets" && event.Subresource == "" && slices.Contains([]string{"get", "list", "watch"}, event.Verb) && event.succeeded()
}

// Matches compares a name with a pattern, in which * stands for any text.
func Matches(pattern, name string) bool {
	first, rest, wild := strings.Cut(pattern, "*")
	if !wild {
		return pattern == name
	}
	if !strings.HasPrefix(name, first) {
		return false
	}
	name = name[len(first):]
	parts := strings.Split(rest, "*")
	for _, part := range parts[:len(parts)-1] {
		index := strings.Index(name, part)
		if index < 0 {
			return false
		}
		name = name[index+len(part):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}
