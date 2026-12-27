package custom

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const memoryRule = `# Agreed with the platform team.
id: ORG-001
title: Production workloads must set memory limits
severity: medium
match:
  kinds: [Deployment, StatefulSet]
  namespaces: ["prod-*"]
expression: |
  object.containers.all(c, has(c.resources.limits.memory))
message: '"Memory limit is missing in " + object.name'
remediation: Set resources.limits.memory for every container.
frameworks: ["custom:platform-baseline/3.2"]
tests:
  - name: missing limit
    object: { containers: [{ name: app }] }
    expect: fail
  - name: with a limit
    object: { containers: [{ name: app, resources: { limits: { memory: 512Mi, cpu: 1 } } }] }
    expect: pass
`

func program(t *testing.T, text string) *Program {
	t.Helper()
	result, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// rule writes a rule with an expression for Deployments.
func rule(expression string) string {
	return "id: ORG-T1\ntitle: Test\nseverity: low\nmatch:\n  kinds: [Deployment]\nexpression: |\n  " + expression + "\nremediation: Fix it.\n"
}

func deployment(namespace, name string, limits map[string]string) domain.Workload {
	return domain.Workload{Metadata: domain.Metadata{Namespace: namespace, Name: name}, Template: domain.PodTemplate{Spec: domain.PodSpec{Containers: []domain.Container{{Name: "app", Image: "app:1", Limits: limits}}}}}
}

func TestRuleFindsWhatItDescribes(t *testing.T) {
	rule := program(t, memoryRule)
	if reason := Ready(rule.RunTests(context.Background())); reason != "" {
		t.Fatalf("the rule is not ready: %s %+v", reason, rule.RunTests(context.Background()))
	}
	managed := deployment("prod-shop", "web-1", nil)
	managed.Metadata.Owners = []domain.OwnerReference{{Kind: "Deployment", Name: "web", Controller: true}}
	state := domain.ClusterState{
		Deployments:  []domain.Workload{deployment("prod-shop", "web", nil), deployment("prod-shop", "api", map[string]string{"memory": "1Gi"}), deployment("test", "web", nil)},
		StatefulSets: []domain.Workload{deployment("prod-data", "queue", nil)},
		ReplicaSets:  []domain.Workload{managed},
	}
	result := rule.Run(context.Background(), NewInventory(state))
	if result.Checked != 3 || result.Passed != 1 || len(result.Findings) != 2 || result.Status != domain.CoverageEvaluated {
		t.Fatalf("result = %+v", result)
	}
	finding := result.Findings[0]
	if finding.RuleID != "ORG-001" || finding.Resource.Name != "web" || finding.Evidence[0].Message != "Memory limit is missing in web" || finding.PrimaryOWASP.ID != "ORG" || finding.Severity != domain.SeverityMedium {
		t.Errorf("finding = %+v", finding)
	}
	// Another expression and message keep the identity.
	changed := program(t, strings.NewReplacer("limits.memory))", "limits.cpu))", "Memory limit is missing", "No limit").Replace(memoryRule))
	if other := changed.Run(context.Background(), NewInventory(state)).Findings[0]; other.Fingerprint != finding.Fingerprint || other.Evidence[0].Field != finding.Evidence[0].Field {
		t.Errorf("the identity changed: %+v", other)
	}
}

func TestExpressionsReadTheModel(t *testing.T) {
	yes, no, replicas, user := true, false, int32(1), int64(0)
	web := deployment("shop", "web", map[string]string{"memory": "3Gi"})
	web.Replicas = &replicas
	web.Metadata.Labels = map[string]string{"app": "web"}
	web.Metadata.Annotations = map[string]string{"api-token": "f9A8sd7f6Asd876fASD76f5a"}
	web.Template.Spec.HostNetwork = true
	web.Template.Spec.AutomountServiceAccountToken = &no
	web.Template.Spec.Containers[0].SecurityContext = domain.ContainerSecurityContext{Privileged: &yes, RunAsUser: &user, AddedCapabilities: []string{"NET_ADMIN"}}
	state := domain.ClusterState{Namespaces: []domain.Namespace{{Metadata: domain.Metadata{Name: "shop", Labels: map[string]string{"stage": "production"}}}}, Deployments: []domain.Workload{web}}
	inventory := NewInventory(state)
	for expression, want := range map[string]bool{
		`object.kind == "Deployment" && object.namespace == "shop"`: true,
		`object.replicas >= 2`: false,
		`object.labels["app"] == "web" && "team" in object.labels`: false,
		`object.namespaceLabels["stage"] == "production"`:          true,
		`object.hostNetwork`: true,
		`object.containers.exists(c, c.securityContext.privileged == true)`:                        true,
		`object.containers.all(c, !has(c.securityContext.readOnlyRootFilesystem))`:                 true,
		`object.containers.all(c, c.securityContext.?readOnlyRootFilesystem.orValue(false))`:       false,
		`has(object.automountServiceAccountToken) && !object.automountServiceAccountToken`:         true,
		`object.containers.all(c, c.securityContext.runAsUser == 0)`:                               true,
		`object.containers.all(c, "NET_ADMIN" in c.securityContext.capabilities.add)`:              true,
		`object.containers.all(c, quantity(c.resources.limits["memory"]) <= quantity("2Gi"))`:      false,
		`object.containers.all(c, c.image.matches("^[a-z]+:[0-9]+$"))`:                             true,
		`object.name.lowerAscii() == "web"`:                                                        true,
		`object.annotations["api-token"] == "[redacted]"`:                                          true,
		`size(object.volumes) == 0 && size(object.initContainers) == 0 && object.nodeName == ""`:   true,
		`object.containers.all(c, c.resources.requests.size() == 0 && !has(c.resources.requests))`: true,
	} {
		result := program(t, rule(expression)).Run(context.Background(), inventory)
		if len(result.Unassessed) > 0 || result.Checked != 1 || (result.Passed == 1) != want {
			t.Errorf("%s: passed %d, not assessed %+v, want %v", expression, result.Passed, result.Unassessed, want)
		}
	}
	// A setting that the object does not have reads as false, and has() tells.
	if unset := program(t, rule(`object.containers.all(c, c.securityContext.readOnlyRootFilesystem)`)).Run(context.Background(), inventory); len(unset.Findings) != 1 {
		t.Errorf("a missing setting gave %+v", unset)
	}
	// A missing key of a map is neither a pass nor a finding.
	if missing := program(t, rule(`object.labels["team"] == "web"`)).Run(context.Background(), inventory); len(missing.Unassessed) != 1 || missing.Status != domain.CoverageNotAssessed || len(missing.Findings) != 0 {
		t.Errorf("a missing label gave %+v", missing)
	}
}

// A costly rule stops at its limit, and the scan goes on with the others.
func TestCostlyRulesDoNotStopAScan(t *testing.T) {
	list := "[" + strings.TrimSuffix(strings.Repeat("1,", 200), ",") + "]"
	costly := program(t, rule(fmt.Sprintf("%s.all(a, %s.all(b, %s.all(c, %s.all(d, a + b + c + d > 0))))", list, list, list, list)))
	state := domain.ClusterState{Deployments: []domain.Workload{deployment("prod-shop", "web", nil), deployment("prod-shop", "api", nil)}}
	start := time.Now()
	findings, coverage, _ := Apply(context.Background(), []Version{{Rule: costly, Number: 1}, {Rule: program(t, memoryRule), Number: 3}}, state)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the rules took %v", took)
	}
	if len(findings) != 2 || coverage.Status != domain.CoveragePartial || coverage.Rules[0].Status != domain.CoverageNotAssessed || len(coverage.Rules[0].Unassessed) != 2 || coverage.Rules[1].Version != 3 || coverage.Rules[1].Status != domain.CoverageEvaluated {
		t.Errorf("findings = %d, coverage = %+v", len(findings), coverage)
	}
	if reason := coverage.Rules[0].Unassessed[0].Reason; !strings.Contains(reason, "too many steps") && !strings.Contains(reason, "longer than") {
		t.Errorf("reason = %q", reason)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if result := program(t, memoryRule).Run(stopped, NewInventory(state)); len(result.Unassessed) != 2 || len(result.Findings) != 0 {
		t.Errorf("a rule without time gave %+v", result)
	}
}

func TestMissingKindsAreNotAPass(t *testing.T) {
	state := domain.ClusterState{Deployments: []domain.Workload{deployment("prod-shop", "web", map[string]string{"memory": "1Gi"})}, Gaps: []domain.CollectionGap{{Kind: domain.KindStatefulSets, Reason: "forbidden"}}}
	result := program(t, memoryRule).Run(context.Background(), NewInventory(state))
	if result.Status != domain.CoveragePartial || !slices.Equal(result.MissingKinds, []string{"StatefulSet"}) || result.Reason != "not collected: StatefulSet" {
		t.Errorf("result = %+v", result)
	}
}

func TestMonitoredRulesHaveNoFindings(t *testing.T) {
	state := domain.ClusterState{}
	for index := range 30 {
		state.Deployments = append(state.Deployments, deployment("prod-shop", fmt.Sprint("web-", index), nil))
	}
	findings, coverage, monitored := Apply(context.Background(), []Version{{Rule: program(t, memoryRule), Number: 1, Monitor: true}}, state)
	if len(findings) != 0 || coverage != nil || len(monitored) != 1 || monitored[0].Failed != 30 || len(monitored[0].Examples) != Examples || monitored[0].Examples[0].Message == "" {
		t.Errorf("findings = %d, coverage = %+v, monitored = %+v", len(findings), coverage, monitored)
	}
}

func TestProblemsSayWhere(t *testing.T) {
	for _, item := range []struct{ name, old, new, want string }{
		{"prefix", "ORG-001", "KSCAN-001", "Line 2, column 5: The id must start with ORG-"},
		{"unknown field", "severity: medium", "severity: medium\nowner: me", `Line 5: The field "owner" is not known.`},
		{"severity", "medium", "urgent", "Line 4, column 11: The severity must be"},
		{"kind", "StatefulSet", "Widget", `KubeHunt cannot check the kind "Widget"`},
		{"pattern", "prod-*", "prod-[", "is not a pattern"},
		{"control", "custom:platform-baseline/3.2", "cis/1", "is not a control"},
		{"typing error", "object.containers.all", "object.containres.all", "Line 9, column 9: "},
		{"other variable", "object.containers.all", "input.containers.all", `Line 9, column 3: "input" is not known.`},
		{"result", "object.containers.all(c, has(c.resources.limits.memory))", "object.name", "must give true or false, and not string"},
		{"message", `'"Memory limit is missing in " + object.name'`, "Memory limit is missing", "put its text in quotes"},
		{"message type", `'"Memory limit is missing in " + object.name'`, "object.replicas", "must give text"},
		{"test field", "{ name: app }", "{ nome: app }", `The object of the test "missing limit" is not valid: unknown field "nome"`},
		{"test type", "containers: [{ name: app }]", "containers: app", "containers cannot be a string"},
		{"expect", "expect: fail", "expect: maybe", "A test must expect pass or fail"},
		{"yaml", "match:", "match: [", "Line "},
		{"no remediation", "remediation: Set resources.limits.memory for every container.", "", `The rule needs the field "remediation"`},
		{"second rule", "    expect: pass\n", "    expect: pass\n---\nid: ORG-2\n", "one rule at a time"},
	} {
		t.Run(item.name, func(t *testing.T) {
			text := strings.Replace(memoryRule, item.old, item.new, 1)
			if text == memoryRule {
				t.Fatal("nothing was replaced")
			}
			if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Errorf("error = %v, want %q", err, item.want)
			}
		})
	}
	if _, err := Parse(nil); err == nil {
		t.Error("an empty rule is fine")
	}
	if _, err := Parse([]byte(strings.Repeat("#", MaxBytes+1))); err == nil {
		t.Error("a huge rule is fine")
	}
}

func TestReadyNeedsBothKindsOfTests(t *testing.T) {
	for want, tests := range map[string][]TestResult{
		"The rule needs at least one test": {{Expect: Pass, Passed: true}},
		"A test of the rule":               {{Expect: Pass, Passed: true}, {Expect: Fail}},
		"2 tests of the rule":              {{Expect: Pass}, {Expect: Fail}},
	} {
		if reason := Ready(tests); !strings.HasPrefix(reason, want) {
			t.Errorf("reason = %q, want %q", reason, want)
		}
	}
	if reason := Ready(nil); reason == "" {
		t.Error("a rule without tests is ready")
	}
}

func TestDigestIsTheSameAfterAnImport(t *testing.T) {
	first := program(t, memoryRule)
	parts := Split([]byte("# The rules of the platform team\n---\n" + memoryRule + "---\n" + rule("true")))
	if len(parts) != 2 {
		t.Fatalf("documents = %q", parts)
	}
	if second := program(t, string(parts[0])); second.Digest() != first.Digest() {
		t.Error("another digest after an import")
	}
	if program(t, strings.Replace(memoryRule, "# Agreed", "# Not agreed", 1)).Digest() != first.Digest() {
		t.Error("a comment changes the digest")
	}
	if program(t, strings.Replace(memoryRule, "medium", "high", 1)).Digest() == first.Digest() {
		t.Error("a severity does not change the digest")
	}
}

func TestEveryFieldHasHelp(t *testing.T) {
	seen := map[string]bool{}
	for _, field := range Fields() {
		if field.Help == "" || seen[field.Path] {
			t.Errorf("field = %+v", field)
		}
		for _, kind := range field.Kinds {
			if !slices.Contains(Kinds(), kind) {
				t.Errorf("%s has the kind %s", field.Path, kind)
			}
		}
		seen[field.Path] = true
	}
	if !seen["object.containers[].resources.limits"] {
		t.Error("the fields of containers are missing")
	}
	for name := range fieldKinds {
		if !seen["object."+name] {
			t.Errorf("no field %s", name)
		}
	}
}

// Every kind arrives with its own settings.
func TestInventoryKnowsEveryKind(t *testing.T) {
	class := "nginx"
	metadata := domain.Metadata{Namespace: "shop", Name: "one"}
	state := domain.ClusterState{
		Pods: []domain.Pod{{Metadata: metadata, Spec: domain.PodSpec{NodeName: "node-1"}}}, Services: []domain.Service{{Metadata: metadata, Type: "LoadBalancer", Ports: []domain.ServicePort{{Port: 80}}}},
		Ingresses:       []domain.Ingress{{Metadata: metadata, IngressClassName: &class, Rules: []domain.IngressRule{{Host: "shop.example.com", Paths: []domain.IngressPath{{Path: "/", Backend: domain.IngressBackend{ServiceName: "web"}}}}}}},
		ServiceAccounts: []domain.ServiceAccount{{Metadata: metadata, ImagePullSecrets: []domain.LocalReference{{Name: "registry"}}}},
		ClusterRoles:    []domain.Role{{Metadata: domain.Metadata{Name: "all"}, Rules: []domain.PolicyRule{{Verbs: []string{"*"}, Resources: []string{"*"}}}}},
		RoleBindings:    []domain.RoleBinding{{Metadata: metadata, RoleRef: domain.RoleReference{Kind: "ClusterRole", Name: "all"}, Subjects: []domain.Subject{{Kind: "Group", Name: "system:authenticated"}}}},
		NetworkPolicies: []domain.NetworkPolicy{{Metadata: metadata, PolicyTypes: []string{"Ingress"}, Ingress: []domain.NetworkPolicyIngressRule{{From: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "0.0.0.0/0"}}, {NamespaceSelector: &domain.LabelSelector{}}}}}}},
		Namespaces:      []domain.Namespace{{Metadata: domain.Metadata{Name: "shop"}}},
	}
	inventory := NewInventory(state)
	for kind, expression := range map[string]string{
		"Pod": `object.nodeName == "node-1"`, "Service": `object.type == "LoadBalancer" && object.ports.exists(p, p.port == 80)`,
		"Ingress":        `object.ingressClassName == "nginx" && object.hosts.exists(h, h.host.endsWith(".example.com") && h.paths.exists(p, p.serviceName == "web"))`,
		"ServiceAccount": `"registry" in object.imagePullSecrets`, "ClusterRole": `object.rules.exists(r, "*" in r.verbs && "*" in r.resources)`,
		"RoleBinding":   `object.roleRef.name == "all" && object.subjects.exists(s, s.name == "system:authenticated")`,
		"NetworkPolicy": `size(object.podSelector) == 0 && object.ingress.exists(r, r.peers.exists(p, p.cidr == "0.0.0.0/0") && r.peers.exists(p, p.everyNamespace && p.anyPod))`,
		"Namespace":     `object.name == "shop"`,
	} {
		result := program(t, strings.Replace(rule(expression), "Deployment", kind, 1)).Run(context.Background(), inventory)
		if result.Passed != 1 {
			t.Errorf("%s: %+v", kind, result)
		}
	}
}
