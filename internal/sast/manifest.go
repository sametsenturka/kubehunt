package sast

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	yaml "go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/kube/collectors"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k01"
	"github.com/sametsenturka/kubehunt/internal/rules/engine"
)

var (
	errTemplate = errors.New("template")
	errSyntax   = errors.New("syntax")
)

// manifestAnalyzer runs the cluster workload rules on manifests, so a file and
// the running workload get the same finding.
type manifestAnalyzer struct{ rules *engine.Engine }

func newManifestAnalyzer() (*manifestAnalyzer, error) {
	rules, err := engine.New(k01.Rules()...)
	if err != nil {
		return nil, fmt.Errorf("prepare manifest rules: %w", err)
	}
	return &manifestAnalyzer{rules: rules}, nil
}

var podPaths = map[string]string{
	"Pod": "spec", "Deployment": "spec.template.spec", "StatefulSet": "spec.template.spec", "DaemonSet": "spec.template.spec",
	"ReplicaSet": "spec.template.spec", "Job": "spec.template.spec", "CronJob": "spec.jobTemplate.spec.template.spec",
}

var manifestMarker = regexp.MustCompile(`(?m)["']?apiVersion["']?\s*:`)

func (analyzer *manifestAnalyzer) scan(ctx context.Context, file *source) (bool, error) {
	if !manifestMarker.Match(file.content) {
		return false, nil
	}
	if bytes.Contains(file.content, []byte("{{")) {
		return false, errTemplate
	}
	decoder := yaml.NewDecoder(bytes.NewReader(file.content))
	found := false
	for {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return found, nil
		}
		if err != nil {
			return found, errSyntax
		}
		if len(document.Content) == 0 {
			continue
		}
		objects := []*yaml.Node{document.Content[0]}
		if kind := child(objects[0], "kind"); kind != nil && kind.Value == "List" {
			if items := child(objects[0], "items"); items != nil {
				objects = items.Content
			}
		}
		for _, object := range objects {
			scanned, err := analyzer.object(ctx, file, object)
			if err != nil {
				return found, err
			}
			found = found || scanned
		}
	}
}

func (analyzer *manifestAnalyzer) object(ctx context.Context, file *source, object *yaml.Node) (bool, error) {
	kind := child(object, "kind")
	if kind == nil || child(object, "apiVersion") == nil {
		return false, nil
	}
	path, supported := podPaths[kind.Value]
	if !supported {
		return true, nil
	}
	specNode := object
	for _, part := range strings.Split(path, ".") {
		if specNode = child(specNode, part); specNode == nil {
			return true, nil
		}
	}
	raw, err := yaml.Marshal(specNode)
	if err != nil {
		return true, errSyntax
	}
	var pod corev1.PodSpec
	if err := sigsyaml.Unmarshal(raw, &pod); err != nil {
		return true, errSyntax
	}
	metadata := domain.Metadata{}
	if node := child(object, "metadata"); node != nil {
		if name := child(node, "name"); name != nil {
			metadata.Name = name.Value
		}
		if namespace := child(node, "namespace"); namespace != nil {
			metadata.Namespace = namespace.Value
		}
	}
	state := domain.ClusterState{}
	spec := collectors.PodSpec(pod)
	workload := []domain.Workload{{Metadata: metadata, Template: domain.PodTemplate{Spec: spec}}}
	switch kind.Value {
	case "Pod":
		state.Pods = []domain.Pod{{Metadata: metadata, Spec: spec}}
	case "Deployment":
		state.Deployments = workload
	case "StatefulSet":
		state.StatefulSets = workload
	case "DaemonSet":
		state.DaemonSets = workload
	case "ReplicaSet":
		state.ReplicaSets = workload
	case "Job":
		state.Jobs = workload
	case "CronJob":
		state.CronJobs = workload
	}
	findings, err := analyzer.rules.Evaluate(ctx, state)
	if err != nil {
		return true, err
	}
	for _, finding := range findings {
		line := kind.Line
		var messages []string
		for _, evidence := range finding.Evidence {
			if located := locate(object, evidence.Field); located > line {
				line = located
			}
			messages = append(messages, evidence.Message)
		}
		result := file.report(rule{id: finding.RuleID, title: finding.Title, severity: finding.Severity, confidence: "high", cwe: "CWE-250",
			message: kind.Value + "/" + metadata.Name + ": " + strings.Join(messages, " "), remediation: finding.Remediation}, line, 1)
		result.Language = "Kubernetes manifest"
	}
	return true, nil
}

func child(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

var fieldPart = regexp.MustCompile(`^([^\[]+)(?:\[name=(.+)\])?$`)

// locate returns the line of the deepest existing part of an evidence field.
func locate(object *yaml.Node, field string) int {
	line, node := 0, object
	for _, part := range splitField(field) {
		match := fieldPart.FindStringSubmatch(part)
		if match == nil || node == nil || node.Kind != yaml.MappingNode {
			return line
		}
		var next *yaml.Node
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == match[1] {
				line, next = node.Content[index].Line, node.Content[index+1]
			}
		}
		if next == nil {
			return line
		}
		if match[2] != "" {
			var item *yaml.Node
			for _, candidate := range next.Content {
				if name := child(candidate, "name"); name != nil && name.Value == match[2] {
					item, line = candidate, candidate.Line
				}
			}
			next = item
		}
		node = next
	}
	return line
}

// splitField splits on dots outside brackets, because names can contain dots.
func splitField(field string) []string {
	var result []string
	depth, start := 0, 0
	for index, character := range field {
		switch character {
		case '[':
			depth++
		case ']':
			depth--
		case '.':
			if depth == 0 {
				result = append(result, field[start:index])
				start = index + 1
			}
		}
	}
	return append(result, field[start:])
}
