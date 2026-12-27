// Package workflow executes bounded, non-authoritative analysis DAGs.
package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/verification"
)

type Node struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	X            int    `json:"x"`
	Y            int    `json:"y"`
	Namespace    string `json:"namespace,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Category     string `json:"category,omitempty"`
	Selection    []int  `json:"selection,omitempty"`
	BaseURL      string `json:"baseURL,omitempty"`
	Model        string `json:"model,omitempty"`
	Credential   string `json:"credential,omitempty"`
	Instructions string `json:"instructions,omitempty"`
}
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}
type Definition struct {
	Version int    `json:"version"`
	Nodes   []Node `json:"nodes"`
	Edges   []Edge `json:"edges"`
}
type Finding struct {
	Index int            `json:"index"`
	Value domain.Finding `json:"value"`
}
type Claim struct {
	Producer  string               `json:"producer"`
	Path      ai.AttackPath        `json:"path"`
	Check     *verification.Result `json:"check,omitempty"`
	CheckedAt string               `json:"checkedAt,omitempty"`
}
type Note struct {
	Producer string `json:"producer"`
	Text     string `json:"text"`
}
type Data struct {
	Findings []Finding `json:"findings"`
	Claims   []Claim   `json:"claims"`
	Notes    []Note    `json:"notes"`
}
type Step struct {
	Status    string    `json:"status"`
	Error     string    `json:"error,omitempty"`
	StartedAt time.Time `json:"startedAt"`
	EndedAt   time.Time `json:"endedAt"`
	Input     *Data     `json:"input,omitempty"`
	Output    *Data     `json:"output,omitempty"`
	Tokens    *int      `json:"tokens,omitempty"`
}
type State struct {
	ID         string                 `json:"id"`
	Revision   uint64                 `json:"revision"`
	Cluster    domain.ClusterMetadata `json:"cluster"`
	Definition Definition             `json:"definition"`
	Status     string                 `json:"status"`
	Steps      map[string]Step        `json:"steps"`
}
type ModelFunc func(context.Context, Node, string, string) (ai.WorkflowResponse, error)
type VerifyFunc func(context.Context, []Claim) ([]Claim, error)
type Run struct {
	mu        sync.Mutex
	state     State
	source    Data
	approvals map[string]chan struct{}
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)

func Validate(d Definition) error {
	if d.Version != 1 || len(d.Nodes) < 2 || len(d.Nodes) > 24 || len(d.Edges) > 48 {
		return fmt.Errorf("use version 1 with 2–24 nodes and at most 48 edges")
	}
	nodes := map[string]Node{}
	incoming := map[string]int{}
	outgoing := map[string][]string{}
	sources, reports, models := 0, 0, 0
	for _, n := range d.Nodes {
		if !identifier.MatchString(n.ID) {
			return fmt.Errorf("invalid node ID")
		}
		if _, ok := nodes[n.ID]; ok {
			return fmt.Errorf("duplicate node ID")
		}
		nodes[n.ID] = n
		switch n.Type {
		case "source":
			sources++
		case "report":
			reports++
		case "selection", "filter", "split", "merge", "compare", "approval", "verify":
		case "model":
			models++
			if !identifier.MatchString(n.Credential) || strings.TrimSpace(n.Model) == "" || len(n.Model) > 160 || len(n.Instructions) > 2048 {
				return fmt.Errorf("model requires a credential reference, model name and instructions under 2 KiB")
			}
			if err := ai.ValidateWorkflowEndpoint(n.BaseURL); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported node type")
		}
		if len(n.Namespace) > 253 || len(n.Category) > 8 || len(n.Selection) > 5000 || n.X < 0 || n.X > 4000 || n.Y < 0 || n.Y > 4000 {
			return fmt.Errorf("node configuration exceeds limits")
		}
		if n.Severity != "" && domain.Severity(n.Severity).Rank() == 0 {
			return fmt.Errorf("invalid severity")
		}
	}
	if sources != 1 || reports < 1 || models > 8 {
		return fmt.Errorf("require one source, at least one report, at most eight models")
	}
	seen := map[Edge]bool{}
	for _, e := range d.Edges {
		if _, ok := nodes[e.From]; !ok {
			return fmt.Errorf("unknown edge source")
		}
		if _, ok := nodes[e.To]; !ok {
			return fmt.Errorf("unknown edge target")
		}
		if seen[e] {
			return fmt.Errorf("duplicate edge")
		}
		seen[e] = true
		incoming[e.To]++
		outgoing[e.From] = append(outgoing[e.From], e.To)
	}
	queue := []string{}
	for _, n := range d.Nodes {
		if n.Type == "source" {
			if incoming[n.ID] != 0 {
				return fmt.Errorf("source cannot have inputs")
			}
			queue = append(queue, n.ID)
		} else if incoming[n.ID] == 0 {
			return fmt.Errorf("disconnected node")
		}
		if n.Type == "report" && len(outgoing[n.ID]) != 0 {
			return fmt.Errorf("report must be terminal")
		}
		if n.Type != "report" && len(outgoing[n.ID]) == 0 {
			return fmt.Errorf("every branch must end in a report")
		}
	}
	visited := 0
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		visited++
		for _, to := range outgoing[id] {
			incoming[to]--
			if incoming[to] == 0 {
				queue = append(queue, to)
			}
		}
	}
	if visited != len(nodes) {
		return fmt.Errorf("cycles are not allowed")
	}
	return nil
}
func NewRun(id string, d Definition, scan domain.ScanResult, revision uint64) (*Run, error) {
	if err := Validate(d); err != nil {
		return nil, err
	}
	for _, n := range d.Nodes {
		for _, i := range n.Selection {
			if i < 0 || i >= len(scan.Findings) {
				return nil, fmt.Errorf("selection does not exist in this scan")
			}
		}
	}
	r := &Run{state: State{ID: id, Revision: revision, Cluster: scan.State.Cluster, Definition: d, Status: "running", Steps: map[string]Step{}}, approvals: map[string]chan struct{}{}}
	for _, n := range d.Nodes {
		r.state.Steps[n.ID] = Step{Status: "pending"}
		if n.Type == "approval" {
			r.approvals[n.ID] = make(chan struct{})
		}
	}
	for i, f := range scan.Findings {
		// The model input is size limited, and the score repeats other facts.
		f.RiskScore = nil
		r.source.Findings = append(r.source.Findings, Finding{Index: i, Value: f})
	}
	return r, nil
}
func (r *Run) Snapshot() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, _ := json.Marshal(r.state)
	var copy State
	_ = json.Unmarshal(raw, &copy)
	return copy
}
func (r *Run) Approve(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Status != "running" || r.state.Steps[id].Status != "waiting_approval" {
		return false
	}
	ch, ok := r.approvals[id]
	if !ok {
		return false
	}
	delete(r.approvals, id)
	close(ch)
	return true
}
func merge(inputs []Data) Data {
	out := Data{}
	seenF := map[int]bool{}
	seenC := map[string]bool{}
	seenN := map[Note]bool{}
	for _, in := range inputs {
		for _, f := range in.Findings {
			if !seenF[f.Index] {
				out.Findings = append(out.Findings, f)
				seenF[f.Index] = true
			}
		}
		for _, c := range in.Claims {
			b, _ := json.Marshal(c)
			key := string(b)
			if !seenC[key] {
				out.Claims = append(out.Claims, c)
				seenC[key] = true
			}
		}
		for _, n := range in.Notes {
			if !seenN[n] {
				out.Notes = append(out.Notes, n)
				seenN[n] = true
			}
		}
	}
	return out
}
func (r *Run) Execute(parent context.Context, keys map[string]string, model ModelFunc, verify VerifyFunc) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	defer func() {
		for k := range keys {
			delete(keys, k)
		}
	}()
	outputs := map[string]Data{}
	failed := false
	for len(outputs) < len(r.state.Definition.Nodes) && !failed && ctx.Err() == nil {
		ready := []Node{}
		for _, n := range r.state.Definition.Nodes {
			if _, ok := outputs[n.ID]; ok {
				continue
			}
			ok := true
			for _, e := range r.state.Definition.Edges {
				if e.To == n.ID {
					if _, done := outputs[e.From]; !done {
						ok = false
					}
				}
			}
			if ok {
				ready = append(ready, n)
			}
			if len(ready) == 2 {
				break
			}
		}
		if len(ready) == 0 {
			failed = true
			break
		}
		type outcome struct {
			id   string
			data Data
			err  error
		}
		results := make(chan outcome, len(ready))
		var wg sync.WaitGroup
		for _, n := range ready {
			inputs := []Data{}
			for _, e := range r.state.Definition.Edges {
				if e.To == n.ID {
					inputs = append(inputs, outputs[e.From])
				}
			}
			input := merge(inputs)
			wg.Add(1)
			go func(n Node, in Data) {
				defer wg.Done()
				r.mu.Lock()
				r.state.Steps[n.ID] = Step{Status: "running", StartedAt: time.Now().UTC(), Input: &in}
				r.mu.Unlock()
				out, tokens, err := r.executeNode(ctx, n, in, keys, model, verify)
				// Provider-controlled text must not echo any submitted credential into run state.
				raw, _ := json.Marshal(out)
				for _, key := range keys {
					if key != "" {
						encoded, _ := json.Marshal(key)
						raw = []byte(strings.ReplaceAll(string(raw), string(encoded[1:len(encoded)-1]), "[REDACTED]"))
					}
				}
				var clean Data
				_ = json.Unmarshal(raw, &clean)
				out = clean
				if len(raw) > 512<<10 {
					err = fmt.Errorf("step output exceeds 512 KiB")
				}
				r.mu.Lock()
				s := r.state.Steps[n.ID]
				s.EndedAt = time.Now().UTC()
				s.Tokens = tokens
				if err != nil {
					s.Status = "failed"
					s.Error = "Step failed: check configuration, input size, provider availability or run deadline."
				} else {
					s.Status = "completed"
					s.Output = &out
				}
				r.state.Steps[n.ID] = s
				r.mu.Unlock()
				results <- outcome{n.ID, out, err}
			}(n, input)
		}
		wg.Wait()
		close(results)
		for result := range results {
			if result.err != nil {
				failed = true
			} else {
				outputs[result.id] = result.data
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.Status = "completed"
	if failed {
		r.state.Status = "failed"
	}
	if ctx.Err() != nil {
		r.state.Status = "cancelled"
	}
	for id, s := range r.state.Steps {
		if s.Status == "pending" {
			s.Status = "skipped"
			r.state.Steps[id] = s
		}
	}
}
func (r *Run) executeNode(ctx context.Context, n Node, in Data, keys map[string]string, model ModelFunc, verify VerifyFunc) (Data, *int, error) {
	out := in
	switch n.Type {
	case "source":
		out = r.source
	case "selection", "filter":
		out.Findings = nil
		selected := map[int]bool{}
		for _, i := range n.Selection {
			selected[i] = true
		}
		for _, f := range in.Findings {
			v := f.Value
			match := n.Category == "" || v.PrimaryOWASP.ID == n.Category
			for _, c := range v.RelatedOWASP {
				match = match || c.ID == n.Category
			}
			if n.Type == "selection" {
				if selected[f.Index] {
					out.Findings = append(out.Findings, f)
				}
			} else if match && (n.Namespace == "" || v.Resource.Namespace == n.Namespace) && (n.Severity == "" || string(v.Severity) == n.Severity) {
				out.Findings = append(out.Findings, f)
			}
		}
	case "model":
		if model == nil || keys[n.Credential] == "" {
			return Data{}, nil, fmt.Errorf("missing model or credential")
		}
		raw, _ := json.Marshal(in)
		if len(raw) > 24<<10 {
			return Data{}, nil, fmt.Errorf("model input exceeds 24 KiB; select fewer findings")
		}
		stepCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		response, err := model(stepCtx, n, keys[n.Credential], string(raw))
		if err != nil {
			return Data{}, nil, err
		}
		// Carry selected evidence forward, but replace branch hypotheses with this model's answer.
		out.Claims = nil
		out.Notes = []Note{{Producer: n.ID, Text: response.Analysis}}
		for _, p := range response.Paths {
			out.Claims = append(out.Claims, Claim{Producer: n.ID, Path: p})
		}
		return out, response.Tokens, nil
	case "compare":
		groups := map[string][]string{}
		for _, claim := range in.Claims {
			b, _ := json.Marshal(claim.Path.Steps)
			key := string(b)
			groups[key] = append(groups[key], claim.Producer)
		}
		ordered := []string{}
		for k := range groups {
			ordered = append(ordered, k)
		}
		sort.Strings(ordered)
		out.Notes = append(append([]Note{}, in.Notes...), Note{Producer: n.ID, Text: "Exact step-sequence comparison only. Agreement is not verification. Different sequences may represent disagreement or different coverage."})
		for _, k := range ordered {
			out.Notes = append(out.Notes, Note{Producer: n.ID, Text: fmt.Sprintf("Producers %s proposed %s", strings.Join(groups[k], ", "), k)})
		}
	case "approval":
		r.mu.Lock()
		ch := r.approvals[n.ID]
		s := r.state.Steps[n.ID]
		s.Status = "waiting_approval"
		r.state.Steps[n.ID] = s
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return Data{}, nil, ctx.Err()
		case <-ch:
		}
	case "verify":
		if verify == nil {
			return Data{}, nil, fmt.Errorf("verification unavailable")
		}
		if len(in.Claims) == 0 {
			out.Notes = append(append([]Note{}, in.Notes...), Note{Producer: n.ID, Text: "NOT_ASSESSED: no structured path claims to verify."})
			break
		}
		claims, err := verify(ctx, in.Claims)
		if err != nil {
			return Data{}, nil, err
		}
		out.Claims = claims
	case "split", "merge", "report":
	default:
		return Data{}, nil, fmt.Errorf("unsupported node")
	}
	return out, nil, nil
}
