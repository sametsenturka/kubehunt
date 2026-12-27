package supply

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/image"
)

const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestRequestsPreferTheContentThatNodesRun(t *testing.T) {
	template := func(images ...string) domain.PodTemplate {
		var result domain.PodTemplate
		for _, name := range images {
			result.Spec.Containers = append(result.Spec.Containers, domain.Container{Name: name, Image: name})
		}
		return result
	}
	running := domain.Pod{Metadata: domain.Metadata{Namespace: "shop", Name: "web-0", Owners: []domain.OwnerReference{{Kind: "StatefulSet", Name: "web", Controller: true}}}}
	running.Spec.Containers = []domain.Container{{Name: "web", Image: "web:1", ImageDigest: digest}}
	state := domain.ClusterState{
		StatefulSets: []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web"}, Template: template("web:1", "sidecar:1")}},
		CronJobs:     []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "nightly"}, Template: template("web:1")}},
		Pods:         []domain.Pod{running},
	}
	var got []string
	for _, request := range Requests(state) {
		for _, workload := range request.Workloads {
			got = append(got, request.Reference+" "+request.Digest+" "+workload.Kind)
		}
	}
	want := []string{"sidecar:1  StatefulSet", "web:1  CronJob", "web:1 " + digest + " StatefulSet"}
	if !slices.Equal(got, want) {
		t.Errorf("Requests() = %q, want %q", got, want)
	}
}

type fakeSource struct{ opened chan string }

func (source fakeSource) Open(_ context.Context, reference string) (v1.Image, error) {
	source.opened <- reference
	if reference == "broken:1" {
		return nil, errors.New("unauthorized")
	}
	return empty.Image, nil
}

type fakeDatabase struct{ err error }

func (database fakeDatabase) Load(context.Context, []string) error { return database.err }
func (fakeDatabase) Match([]image.Package) ([]domain.Vulnerability, int) {
	return []domain.Vulnerability{{ID: "CVE-1", FixedVersion: "2"}, {ID: "CVE-2"}}, 0
}
func (fakeDatabase) Notes([]image.Package) []string       { return []string{"release note"} }
func (fakeDatabase) Covers(image.Package) bool            { return true }
func (fakeDatabase) Status() domain.VulnerabilityDatabase { return domain.VulnerabilityDatabase{} }

func TestScanKeepsOtherImagesWhenOneFails(t *testing.T) {
	source := fakeSource{opened: make(chan string, 2)}
	result, err := Scanner{Source: source, Database: fakeDatabase{}, IgnoreUnfixed: true}.Scan(context.Background(), []Request{{Reference: "broken:1"}, {Reference: "web:1", Digest: digest}})
	if err != nil {
		t.Fatal(err)
	}
	broken, web := result.Images[0], result.Images[1]
	if broken.Error == "" || len(broken.Vulnerabilities) != 0 {
		t.Errorf("broken image = %+v, want an error and no vulnerabilities", broken)
	}
	if web.Error != "" || len(web.Vulnerabilities) != 1 || web.Hidden != 1 {
		t.Errorf("image = %+v, want one fixable and one hidden vulnerability", web)
	}
	opened := []string{<-source.opened, <-source.opened}
	slices.Sort(opened)
	if want := []string{"broken:1", "index.docker.io/library/web@" + digest}; !reflect.DeepEqual(opened, want) {
		t.Errorf("opened = %q, want %q", opened, want)
	}
}

func TestScanFailsWithoutADatabase(t *testing.T) {
	source := fakeSource{opened: make(chan string, 1)}
	if _, err := (Scanner{Source: source, Database: fakeDatabase{err: errors.New("offline")}}).Scan(context.Background(), []Request{{Reference: "web:1"}}); err == nil {
		t.Fatal("Scan() error = nil, because an empty result would look like a clean image")
	}
}
