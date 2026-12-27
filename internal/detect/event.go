// Package detect reads the audit log of the Kubernetes API server and finds
// signs of an attack in it. It works on events that the cluster wrote, so it
// needs no agent, and it cannot block anything.
package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// longestText limits what a request can put into the database.
	longestText = 253
	mostGroups  = 20
	mostDetails = 10
)

// Event is what KubeHunt keeps of an audit event. The content of requests and
// answers is judged while the event is read, and then forgotten.
type Event struct {
	store.AuditEvent
	// ID names the request and its stage.
	ID string
	// facts are only known while the event is judged.
	facts facts
}

// facts are what the content of a request says.
type facts struct {
	// admin is set if a binding grants cluster-admin, to these subjects.
	admin    bool
	subjects []string
	// host lists how a pod reaches the node.
	host []string
	// blind is set if the audit policy left out content that a rule needs.
	blind bool
	dry   bool
}

// raw is an audit event as the API server writes it. Everything else in it is
// skipped. RequestURI is never kept, because the address of an exec request
// contains the command.
type raw struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
	AuditID    string `json:"auditID"`
	Stage      string `json:"stage"`
	RequestURI string `json:"requestURI"`
	Verb       string `json:"verb"`
	User       struct {
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	} `json:"user"`
	Impersonated *struct {
		Username string `json:"username"`
	} `json:"impersonatedUser"`
	SourceIPs []string `json:"sourceIPs"`
	UserAgent string   `json:"userAgent"`
	Object    *struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		APIGroup    string `json:"apiGroup"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	Status *struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	Request  json.RawMessage   `json:"requestObject"`
	Response json.RawMessage   `json:"responseObject"`
	Received time.Time         `json:"requestReceivedTimestamp"`
	Finished time.Time         `json:"stageTimestamp"`
	Items    []json.RawMessage `json:"items"`
}

// Batch is what a reader understood.
type Batch struct {
	Events []Event
	// Broken counts what is not an audit event, and Skipped the events of other
	// stages.
	Broken, Skipped int
}

// Size is the number of events that arrived.
func (batch Batch) Size() int { return len(batch.Events) + batch.Broken + batch.Skipped }

var errNoEvents = errors.New("this is not an audit log of Kubernetes. Send an EventList, or events of audit.k8s.io/v1")

// Read understands what the webhook of an API server sends (an EventList), a
// JSON array of events, and events one after another as in a log file.
func Read(input io.Reader) (Batch, error) {
	var batch Batch
	decoder := json.NewDecoder(input)
	for {
		var value json.RawMessage
		if err := decoder.Decode(&value); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			var syntax *json.SyntaxError
			if errors.As(err, &syntax) || errors.Is(err, io.ErrUnexpectedEOF) {
				return batch, errNoEvents
			}
			return batch, err
		}
		if len(value) > 0 && value[0] == '[' {
			var items []json.RawMessage
			if json.Unmarshal(value, &items) != nil {
				return batch, errNoEvents
			}
			for _, item := range items {
				batch.add(item)
			}
			continue
		}
		batch.add(value)
	}
	if batch.Size() > 0 && batch.Size() == batch.Broken {
		return batch, errNoEvents
	}
	return batch, nil
}

func (batch *Batch) add(data []byte) {
	var event raw
	if json.Unmarshal(data, &event) != nil {
		batch.Broken++
		return
	}
	if event.Kind == "EventList" && strings.HasPrefix(event.APIVersion, "audit.k8s.io/") {
		for _, item := range event.Items {
			var single raw
			if json.Unmarshal(item, &single) != nil {
				batch.Broken++
				continue
			}
			batch.keep(single)
		}
		return
	}
	batch.keep(event)
}

func (batch *Batch) keep(event raw) {
	at := event.Finished
	if at.IsZero() {
		at = event.Received
	}
	if event.AuditID == "" || event.Stage == "" || event.Verb == "" || at.IsZero() {
		batch.Broken++
		return
	}
	if event.Stage != "ResponseComplete" && event.Stage != "Panic" {
		batch.Skipped++
		return
	}
	batch.Events = append(batch.Events, understand(event, at))
}

func short(text string) string {
	text = strings.ToValidUTF8(text, "�")
	if len(text) <= longestText {
		return text
	}
	return strings.ToValidUTF8(text[:longestText], "") + "…"
}

func understand(from raw, at time.Time) Event {
	event := Event{ID: from.AuditID + "/" + from.Stage, AuditEvent: store.AuditEvent{
		At: at.UTC(), User: short(from.User.Username), Verb: short(from.Verb), Agent: short(from.UserAgent), Address: address(from.SourceIPs),
	}}
	for _, group := range from.User.Groups[:min(len(from.User.Groups), mostGroups)] {
		event.Groups = append(event.Groups, short(group))
	}
	if from.Impersonated != nil {
		event.As = short(from.Impersonated.Username)
	}
	if from.Status != nil {
		event.Code = from.Status.Code
	}
	target, err := url.Parse(from.RequestURI)
	if err == nil {
		event.facts.dry = target.Query().Get("dryRun") != ""
	}
	if from.Object == nil {
		if err == nil {
			event.Path = short(target.Path)
		}
		return event
	}
	event.Resource, event.Subresource, event.APIGroup = short(from.Object.Resource), short(from.Object.Subresource), short(from.Object.APIGroup)
	event.Namespace, event.Name = short(from.Object.Namespace), short(from.Object.Name)
	if event.Subresource == "" && slices.Contains([]string{"create", "update", "patch"}, event.Verb) {
		switch {
		case isBinding(event.Resource):
			event.facts.binding(from)
		case isWorkload(event.Resource):
			event.facts.pod(from)
		}
		if event.Name == "" { // A generated name is only in the answer.
			event.Name = short(named(from.Response, from.Request))
		}
	}
	return event
}

// address picks the address that tells most. The list starts with what the
// client claims, so an address outside of private networks counts wherever it
// is, and otherwise the last one, which the API server saw itself.
func address(list []string) string {
	for _, text := range slices.Backward(list) {
		if public(text) {
			return text
		}
	}
	if len(list) == 0 {
		return ""
	}
	if parsed, err := netip.ParseAddr(list[len(list)-1]); err == nil {
		return parsed.String()
	}
	return ""
}

// shared is the range that providers use between them and their customers. Some
// clusters give it to their pods.
var shared = netip.MustParsePrefix("100.64.0.0/10")

func public(text string) bool {
	parsed, err := netip.ParseAddr(text)
	if err != nil {
		return false
	}
	parsed = parsed.Unmap()
	return parsed.IsGlobalUnicast() && !parsed.IsPrivate() && !shared.Contains(parsed)
}

func isBinding(resource string) bool {
	return resource == "clusterrolebindings" || resource == "rolebindings"
}

// workloads maps the resources that run containers to their kinds.
var workloads = map[string]string{
	"pods": "Pod", "replicationcontrollers": "ReplicationController", "deployments": "Deployment", "replicasets": "ReplicaSet", "statefulsets": "StatefulSet", "daemonsets": "DaemonSet", "jobs": "Job", "cronjobs": "CronJob",
}

func isWorkload(resource string) bool { return workloads[resource] != "" }

func object(data []byte) bool {
	data = bytes.TrimSpace(data)
	return len(data) > 0 && data[0] == '{'
}

func named(contents ...json.RawMessage) string {
	for _, content := range contents {
		var item struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if object(content) && json.Unmarshal(content, &item) == nil && item.Metadata.Name != "" {
			return item.Metadata.Name
		}
	}
	return ""
}

func (facts *facts) binding(from raw) {
	type binding struct {
		Kind string `json:"kind"`
		Role struct {
			Name string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"subjects"`
	}
	facts.blind = true
	for _, content := range []json.RawMessage{from.Response, from.Request} {
		var item binding
		if !object(content) || json.Unmarshal(content, &item) != nil || item.Role.Name == "" {
			continue // A patch does not repeat the role, and an error has none.
		}
		facts.blind = false
		if facts.admin = item.Role.Name == "cluster-admin"; !facts.admin {
			return
		}
		for _, subject := range item.Subjects[:min(len(item.Subjects), mostDetails)] {
			name := subject.Name
			if subject.Namespace != "" {
				name = subject.Namespace + "/" + name
			}
			facts.subjects = append(facts.subjects, short(subject.Kind+"/"+name))
		}
		return
	}
}

type podSpec struct {
	HostNetwork bool        `json:"hostNetwork"`
	HostPID     bool        `json:"hostPID"`
	HostIPC     bool        `json:"hostIPC"`
	Containers  []container `json:"containers"`
	Init        []container `json:"initContainers"`
	Volumes     []struct {
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
	} `json:"volumes"`
	// Workloads hold the pod in a template, and a CronJob holds a job.
	Template *struct {
		Spec *podSpec `json:"spec"`
	} `json:"template"`
	Job *struct {
		Spec *podSpec `json:"spec"`
	} `json:"jobTemplate"`
}

type container struct {
	Security *struct {
		Privileged   bool `json:"privileged"`
		Capabilities *struct {
			Add []string `json:"add"`
		} `json:"capabilities"`
	} `json:"securityContext"`
}

// powerful are the capabilities that lead to the node on their own.
var powerful = []string{"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "BPF"}

func (facts *facts) pod(from raw) {
	facts.blind = true
	for _, content := range []json.RawMessage{from.Request, from.Response} {
		var item struct {
			Spec *podSpec `json:"spec"`
		}
		if !object(content) || json.Unmarshal(content, &item) != nil || item.Spec == nil {
			continue
		}
		spec := item.Spec
		if spec.Job != nil && spec.Job.Spec != nil {
			spec = spec.Job.Spec
		}
		if spec.Template != nil && spec.Template.Spec != nil {
			spec = spec.Template.Spec
		}
		facts.blind, facts.host = false, spec.reaches()
		return
	}
	// A JSON patch is a list of steps, and tells too little.
	facts.blind = facts.blind && from.Verb == "create"
}

// reaches lists the settings with which a pod gets at its node.
func (spec *podSpec) reaches() []string {
	var found []string
	add := func(text string) {
		if len(found) < mostDetails && !slices.Contains(found, text) {
			found = append(found, text)
		}
	}
	for _, item := range slices.Concat(spec.Containers, spec.Init) {
		if item.Security == nil {
			continue
		}
		if item.Security.Privileged {
			add("privileged container")
		}
		if item.Security.Capabilities != nil {
			for _, name := range item.Security.Capabilities.Add {
				if name = strings.TrimPrefix(strings.ToUpper(name), "CAP_"); slices.Contains(powerful, name) {
					add("capability " + name)
				}
			}
		}
	}
	for _, item := range []struct {
		set  bool
		name string
	}{{spec.HostPID, "host processes"}, {spec.HostNetwork, "host network"}, {spec.HostIPC, "host IPC"}} {
		if item.set {
			add(item.name)
		}
	}
	for _, volume := range spec.Volumes {
		if volume.HostPath != nil {
			add(fmt.Sprintf("host path %s", short(volume.HostPath.Path)))
		}
	}
	return found
}
