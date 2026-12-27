package history

import (
	"cmp"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// scannedImages says for every image what is in it and who uses it.
func scannedImages(result domain.ScanResult, owners *ownership.Index) []store.ScannedImage {
	items := make([]store.ScannedImage, 0, len(result.Images.Images))
	for _, report := range result.Images.Images {
		item := store.ScannedImage{Contents: report.Inventory, Affected: map[int]store.ImagePackage{}, ClusterImage: store.ClusterImage{
			Reference: report.Reference, Referenced: report.Digest, System: report.OS, Packages: report.Packages,
			Severity: store.SeverityNone, Rank: -1, Counts: map[string]int{}, Total: len(report.Vulnerabilities), Error: report.Error, NotAssessed: report.NotAssessed,
		}}
		if report.Inventory != nil {
			// It also lists the packages that no advisory data exists for.
			item.ClusterImage.Packages = len(report.Inventory.Components)
			item.System = cmp.Or(item.System, report.Inventory.System)
		}
		if report.Error != "" || len(report.NotAssessed) > 0 {
			item.Severity, item.Rank = store.SeverityNotAssessed, 0
		}
		for _, known := range report.Vulnerabilities {
			item.Counts[string(known.Severity)]++
			item.Risk, item.Exploited = max(item.Risk, known.Priority), item.Exploited || known.KnownExploited
			if rank := known.Severity.Rank(); rank >= item.Rank {
				item.Severity, item.Rank = string(known.Severity), rank
			}
			if report.Inventory == nil {
				continue
			}
			for _, position := range report.Inventory.Affected(known) {
				part := item.Affected[position]
				part.Vulnerabilities++
				part.Exploited = part.Exploited || known.KnownExploited
				if part.Severity == "" || known.Severity.Rank() > part.Severity.Rank() {
					part.Severity = known.Severity
				}
				item.Affected[position] = part
			}
		}
		for _, workload := range report.Workloads {
			item.UsedBy = append(item.UsedBy, store.ImageUse{Namespace: workload.Namespace, Kind: workload.Kind, Name: workload.Name, Team: owners.Of(workload).Team})
		}
		items = append(items, item)
	}
	return items
}
