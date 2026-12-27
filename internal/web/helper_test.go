package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/supply"
)

// newDashboard returns the only cluster of a console that keeps its history in
// memory.
func newDashboard(ctx context.Context, scanner app.ClusterScanner, options app.ScanOptions) (*clusterTarget, error) {
	return newDashboardWithAnalyzer(ctx, scanner, ai.NewOpenAICompatibleClient(), options)
}

func newDashboardWithAnalyzer(ctx context.Context, scanner app.ClusterScanner, analyzer ai.Analyzer, options app.ScanOptions) (*clusterTarget, error) {
	database, err := store.Open(ctx, "")
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { _ = database.Close() })
	console, err := newConsole(ctx, database, analyzer)
	if err != nil {
		return nil, err
	}
	return console.addTarget("test", scanner, options)
}

func (target *clusterTarget) Handler() http.Handler { return target.console.handler }

// runScanSynchronously scans once and waits for the result.
func runScanSynchronously(target *clusterTarget) {
	id, err := target.begin(target.console.root, "manual", store.System, target.scanOptions, nil)
	if err != nil {
		panic(err)
	}
	_ = target.perform(target.console.root, id, target.scanOptions)
}

// give records a result as if a scan had just found it.
func give(t testing.TB, target *clusterTarget, result *domain.ScanResult) {
	t.Helper()
	if result.State.Cluster.Name == "" {
		result.State.Cluster.Name = "test"
	}
	scanner := target.scanner
	target.scanner = &sequenceScanner{responses: []scannerResponse{{result: *result}}}
	runScanSynchronously(target)
	target.scanner = scanner
	if message := target.snapshot().LastError; message != "" {
		t.Fatal(message)
	}
}

func get(t testing.TB, handler http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	return recorder
}

func submit(t testing.TB, handler http.Handler, path string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// shop is a made-up cluster that changes from day to day. The real scanner reads
// it through a fake API server.
type shop struct {
	name string
	day  int
	// work is the time that a scan takes.
	work func()
	seed uint64
}

func (shop *shop) Connect(context.Context, kubeclient.Options) (kubeclient.Connection, error) {
	if shop.work != nil {
		shop.work()
	}
	client := fake.NewClientset(shop.objects()...)
	client.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{GitVersion: map[bool]string{true: "v1.33.4", false: "v1.35.1"}[shop.name == "staging"]}
	return kubeclient.Connection{Client: client, ContextName: shop.name, ClusterName: shop.name, Server: "https://" + shop.name + ".invalid"}, nil
}

// madeUpContents has five system packages, which can be vulnerable, and more that
// are not.
func madeUpContents(index int, digest string) *domain.ImageInventory {
	system, release := "debian", "12"
	ecosystem, kind := "Debian", "deb"
	if index%4 == 3 {
		system, release, ecosystem, kind = "alpine", "3.22", "Alpine", "apk"
	}
	contents := &domain.ImageInventory{
		Digest: "sha256:" + digest, System: system, Release: release,
		Layers: []domain.ImageLayer{{DiffID: "sha256:" + strings.Repeat("a1", 32), Files: 3200, Packages: true}, {DiffID: "sha256:" + strings.Repeat("b2", 32), Files: 14 + index%50}},
	}
	for position, name := range []string{"openssl", "zlib", "curl", "glibc", "busybox"} {
		version := fmt.Sprintf("%d.%d.%d", 1+position, index%3, index%2)
		contents.Components = append(contents.Components, domain.Component{Ecosystem: ecosystem, Name: name, Version: version, PURL: "pkg:" + kind + "/" + system + "/" + name + "@" + version, Path: "var/lib/" + kind})
	}
	for number := range 20 + index%7 {
		name, version := fmt.Sprintf("module-%d", number), fmt.Sprintf("0.%d.0", number%4)
		contents.Components = append(contents.Components, domain.Component{Ecosystem: []string{"npm", "Go", "PyPI"}[number%3], Name: name, Version: version, PURL: "pkg:generic/" + name + "@" + version, Path: "app/lock"})
	}
	if index%9 == 8 {
		contents.Unmatched = []string{"npm"}
	}
	return contents
}

func (shop *shop) scanner() *app.Scanner {
	scanner := app.NewScanner()
	scanner.Clients = shop
	scanner.Images = func(_ context.Context, _ app.ImageOptions, requests []supply.Request) (*domain.ImageScan, error) {
		result := &domain.ImageScan{}
		for index, request := range requests {
			report := domain.ImageReport{Reference: request.Reference, Workloads: request.Workloads}
			if index%13 == 12 {
				report.Error = "The registry refused the image: unauthorized."
				result.Images = append(result.Images, report)
				continue
			}
			sum := sha256.Sum256([]byte(request.Reference))
			report.Inventory = madeUpContents(int(sum[0]), hex.EncodeToString(sum[:]))
			report.OS, report.Digest, report.Packages = "debian 12", report.Inventory.Digest, len(report.Inventory.Components)
			if report.Inventory.System == "alpine" {
				report.OS = "alpine 3.22"
			}
			if len(report.Inventory.Unmatched) > 0 {
				report.NotAssessed = []string{"The advisory data does not cover npm packages of this image."}
			}
			random := rand.New(rand.NewPCG(uint64(index), 7))
			for number := range 2 + random.IntN(5) {
				cvss := 3 + random.Float64()*7
				severity := domain.SeverityLow
				switch {
				case cvss >= 9:
					severity = domain.SeverityCritical
				case cvss >= 7:
					severity = domain.SeverityHigh
				case cvss >= 4:
					severity = domain.SeverityMedium
				}
				item := domain.Vulnerability{ID: fmt.Sprintf("CVE-2026-%d", 1000+index*10+number), Summary: "Made-up vulnerability for tests", Severity: severity, CVSS: cvss, CVSSVector: "CVSS:3.1/AV:N", Package: []string{"openssl", "zlib", "curl", "glibc", "busybox"}[number%5], Version: report.Inventory.Components[number%5].Version, Ecosystem: report.Inventory.Components[0].Ecosystem, EPSS: random.Float64() / 3, KnownExploited: cvss > 9.4, Priority: int(cvss * 9)}
				if number%3 != 0 {
					item.FixedVersion = "1.1"
				}
				report.Vulnerabilities = append(report.Vulnerabilities, item)
			}
			result.Images = append(result.Images, report)
		}
		return result, nil
	}
	return scanner
}

func (shop *shop) objects() []runtime.Object {
	yes, no := true, false
	objects := []runtime.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("uid-" + shop.name)}}}
	names := []string{"web", "api", "worker", "cache", "queue", "search", "auth", "report"}
	for position, namespace := range []string{"checkout", "payments", "platform", "monitoring", "data"} {
		team := []string{"storefront", "finance", "platform", "platform", "data"}[position]
		marks := map[string]string{"team": team, "pod-security.kubernetes.io/enforce": "baseline"}
		if shop.name == "staging" {
			marks["environment"] = "staging"
			if namespace == "monitoring" {
				// Only some workloads in here say who owns them.
				delete(marks, "team")
			}
		}
		objects = append(objects, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: marks}})
		if position < 2 {
			objects = append(objects, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: namespace}, Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Ingress", "Egress"}}})
		}
		for index, name := range names {
			random := rand.New(rand.NewPCG(shop.seed+uint64(position), uint64(index)))
			added, hardened := random.IntN(70)-30, random.IntN(110)
			if shop.day < added {
				continue
			}
			container := corev1.Container{Name: name, Image: fmt.Sprintf("registry.example.com/%s/%s:1.%d", namespace, name, index%3), Ports: []corev1.ContainerPort{{ContainerPort: 8080}}}
			if shop.day >= hardened {
				container.SecurityContext = &corev1.SecurityContext{RunAsNonRoot: &yes, AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, SeccompProfile: &corev1.SeccompProfile{Type: "RuntimeDefault"}}
			} else if random.IntN(6) == 0 {
				container.SecurityContext = &corev1.SecurityContext{Privileged: &yes}
			}
			labels := map[string]string{"app": name}
			own := map[string]string{}
			if namespace == "monitoring" && index < 3 {
				own["kubehunt.io/team"] = team
			}
			spec := corev1.PodSpec{ServiceAccountName: name, Containers: []corev1.Container{container}, HostNetwork: namespace == "monitoring" && index == 0}
			objects = append(objects,
				&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}},
				&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: own}, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: spec}}})
			if index < 2 {
				kind := corev1.ServiceTypeClusterIP
				if index == 0 && position < 3 {
					kind = corev1.ServiceTypeLoadBalancer
				}
				objects = append(objects, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Spec: corev1.ServiceSpec{Type: kind, Selector: labels, Ports: []corev1.ServicePort{{Port: 80, TargetPort: intstr.FromInt32(8080)}}}})
			}
		}
	}
	return append(objects,
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "deployer"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "deployer"}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "deployer"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "api", Namespace: "payments"}}},
	)
}

// history scans the shops once a day up to now, and returns the console.
func (console *console) history(t testing.TB, days int, shops ...*shop) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	console.database.Now = func() time.Time { return now }
	end := now
	for _, shop := range shops {
		shop.work = func() { now = now.Add(38 * time.Second) }
		scanner := shop.scanner()
		scanner.Now = console.database.Now
		if _, err := console.addTarget(shop.name, scanner, app.ScanOptions{Images: app.ImageOptions{Enabled: true}}); err != nil {
			t.Fatal(err)
		}
	}
	for day := range days {
		now = end.AddDate(0, 0, day+1-days).Add(-2 * time.Hour)
		for index, shop := range shops {
			shop.day = day * 60 / days
			runScanSynchronously(console.targets[len(console.targets)-len(shops)+index])
			if message := console.targets[index].snapshot().LastError; message != "" {
				t.Fatal(message)
			}
		}
		if err := console.watcher.Check(t.Context(), true); err != nil {
			t.Fatal(err)
		}
	}
	now = end
}
