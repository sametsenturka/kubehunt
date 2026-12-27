// Package supply scans container images for known vulnerabilities.
package supply

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/image"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

const (
	parallelImages = 4
	imageTimeout   = 10 * time.Minute
)

var limitations = []string{
	"Package lists are matched locally. Only advisory downloads and registry pulls use the network.",
	"Supported content: Alpine and Debian packages, Go binaries, npm modules, and Python distributions.",
	"Kernel header packages are skipped, because a container uses the kernel of its node.",
	"A listed vulnerability means that the package version is affected, not that the vulnerable code is reachable.",
}

// Matcher is the vulnerability database used by a scan.
type Matcher interface {
	Load(ctx context.Context, ecosystems []string) error
	Match(packages []image.Package) ([]domain.Vulnerability, int)
	Notes(packages []image.Package) []string
	Covers(item image.Package) bool
	Status() domain.VulnerabilityDatabase
}

type Scanner struct {
	Source        image.Source
	Database      Matcher
	IgnoreUnfixed bool
}

// Request is one image and the workloads that run it.
type Request struct {
	Reference string
	// Digest pins the content a node actually resolved, when it is known.
	Digest    string
	Workloads []domain.ResourceReference
}

// Requests lists the distinct images used by a cluster.
func Requests(state domain.ClusterState) []Request {
	index := map[string]int{}
	var result []Request
	covered := map[string]struct{}{}
	add := func(ref domain.ResourceReference, spec domain.PodSpec) {
		for _, containers := range [][]domain.Container{spec.Containers, spec.InitContainers, spec.EphemeralContainers} {
			for _, container := range containers {
				if container.Image == "" {
					continue
				}
				key := container.Image + "\x00" + container.ImageDigest
				position, found := index[key]
				if !found {
					position = len(result)
					index[key] = position
					result = append(result, Request{Reference: container.Image, Digest: container.ImageDigest})
				}
				known := false
				for _, workload := range result[position].Workloads {
					known = known || workload == ref
				}
				if !known {
					result[position].Workloads = append(result[position].Workloads, ref)
				}
				covered[refKey(ref)+container.Image] = struct{}{}
			}
		}
	}
	for _, pod := range state.Pods {
		ref, found := workloadtarget.Owner(pod, state)
		if !found {
			ref = domain.ResourceReference{APIVersion: "v1", Kind: "Pod", Namespace: pod.Metadata.Namespace, Name: pod.Metadata.Name, UID: pod.Metadata.UID}
		}
		add(ref, pod.Spec)
	}
	for _, target := range workloadtarget.Controllers(state) {
		// A running Pod already pins the exact content for these images.
		remaining := domain.PodSpec{}
		for _, container := range append(append([]domain.Container(nil), target.Spec.Containers...), target.Spec.InitContainers...) {
			if _, found := covered[refKey(target.Ref)+container.Image]; !found {
				remaining.Containers = append(remaining.Containers, container)
			}
		}
		add(target.Ref, remaining)
	}
	for _, request := range result {
		sort.Slice(request.Workloads, func(left, right int) bool {
			return refKey(request.Workloads[left]) < refKey(request.Workloads[right])
		})
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].Reference+result[left].Digest < result[right].Reference+result[right].Digest
	})
	return result
}

func refKey(ref domain.ResourceReference) string {
	return ref.Namespace + "/" + ref.Kind + "/" + ref.Name + "\x00"
}

// Scan inventories every image and matches the packages. One failing image is
// reported as not assessed and does not hide the others.
func (scanner Scanner) Scan(ctx context.Context, requests []Request) (*domain.ImageScan, error) {
	images, inventories, err := scanner.inventory(ctx, requests)
	if err != nil {
		return nil, err
	}
	result := &domain.ImageScan{Images: images, Limitations: append([]string(nil), limitations...)}
	needed := map[string]struct{}{}
	for _, inventory := range inventories {
		for _, item := range inventory.Packages {
			needed[item.Ecosystem] = struct{}{}
		}
	}
	ecosystems := make([]string, 0, len(needed))
	for ecosystem := range needed {
		ecosystems = append(ecosystems, ecosystem)
	}
	sort.Strings(ecosystems)
	if err := scanner.Database.Load(ctx, ecosystems); err != nil {
		return nil, fmt.Errorf("scan images: %w", err)
	}
	result.Database = scanner.Database.Status()
	for index := range result.Images {
		report := &result.Images[index]
		if report.Error != "" {
			continue
		}
		vulnerabilities, incomparable := scanner.Database.Match(inventories[index].Packages)
		report.NotAssessed = append(report.NotAssessed, scanner.Database.Notes(inventories[index].Packages)...)
		report.Inventory.Unmatched = scanner.unmatched(report.Inventory, inventories[index].Packages)
		if incomparable > 0 {
			report.NotAssessed = append(report.NotAssessed, fmt.Sprintf("%d packages have versions that cannot be compared.", incomparable))
		}
		for _, item := range vulnerabilities {
			if scanner.IgnoreUnfixed && item.FixedVersion == "" {
				report.Hidden++
				continue
			}
			report.Vulnerabilities = append(report.Vulnerabilities, item)
		}
	}
	return result, nil
}

// unmatched names the ecosystems of an image that the advisory data says nothing
// about.
func (scanner Scanner) unmatched(contents *domain.ImageInventory, packages []image.Package) []string {
	covered := map[string]bool{}
	for _, item := range packages {
		covered[item.Ecosystem] = covered[item.Ecosystem] || scanner.Database.Covers(item)
	}
	var result []string
	for _, item := range contents.Components {
		if !covered[item.Ecosystem] && !slices.Contains(result, item.Ecosystem) {
			result = append(result, item.Ecosystem)
		}
	}
	return result
}

// Contents lists the packages of every image without looking for
// vulnerabilities, so it needs no advisory data.
func (scanner Scanner) Contents(ctx context.Context, requests []Request) ([]domain.ImageReport, error) {
	images, _, err := scanner.inventory(ctx, requests)
	return images, err
}

func (scanner Scanner) inventory(ctx context.Context, requests []Request) ([]domain.ImageReport, []image.Inventory, error) {
	images, inventories := make([]domain.ImageReport, len(requests)), make([]image.Inventory, len(requests))
	slots := make(chan struct{}, parallelImages)
	var wait sync.WaitGroup
	for index, request := range requests {
		wait.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			report := domain.ImageReport{Reference: request.Reference, Digest: request.Digest, Workloads: request.Workloads}
			inventory, err := scanner.inspect(ctx, request)
			if err != nil {
				report.Error = err.Error()
			} else {
				inventories[index] = inventory
				report.OS, report.Packages, report.NotAssessed = inventory.OS, len(inventory.Packages), inventory.NotAssessed
				report.Inventory = &inventory.Contents
				if report.Digest == "" {
					report.Digest = inventory.Digest
				}
			}
			images[index] = report
		})
	}
	wait.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("read images: %w", err)
	}
	return images, inventories, nil
}

func (scanner Scanner) inspect(ctx context.Context, request Request) (image.Inventory, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout)
	defer cancel()
	reference := request.Reference
	if request.Digest != "" && !strings.Contains(reference, "@") {
		if parsed, err := name.ParseReference(reference); err == nil {
			reference = parsed.Context().Digest(request.Digest).Name()
		}
	}
	opened, err := scanner.Source.Open(ctx, reference)
	if err != nil {
		return image.Inventory{}, err
	}
	return image.Inspect(ctx, opened)
}
