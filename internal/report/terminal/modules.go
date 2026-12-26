package terminal

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const topRows = 10

var coverageLabels = map[domain.CoverageStatus]string{
	domain.CoverageEvaluated: "evaluated", domain.CoveragePartial: "partial", domain.CoverageNotAssessed: "not assessed",
}

// printer keeps the first write error, so that sections stay readable.
type printer struct {
	writer io.Writer
	err    error
}

func (out *printer) line(format string, values ...any) {
	if out.err != nil {
		return
	}
	for index, value := range values {
		if text, ok := value.(string); ok {
			values[index] = safeText(text)
		}
	}
	_, out.err = fmt.Fprintf(out.writer, format+"\n", values...)
}

func (out *printer) table(rows func(*printer)) {
	table := tabwriter.NewWriter(out.writer, 0, 4, 2, ' ', 0)
	inner := &printer{writer: table, err: out.err}
	rows(inner)
	if out.err = inner.err; out.err == nil {
		out.err = table.Flush()
	}
}

func (out *printer) finish(section string) error {
	if out.err != nil {
		return fmt.Errorf("render %s: %w", section, out.err)
	}
	return nil
}

func resourceName(resource domain.ResourceReference) string {
	if resource.Namespace == "" {
		return resource.Kind + "/" + resource.Name
	}
	return resource.Kind + "/" + resource.Namespace + "/" + resource.Name
}

func renderPosture(writer io.Writer, result domain.ScanResult) error {
	out := &printer{writer: writer}
	if len(result.State.Gaps) > 0 {
		out.line("\nNot collected:")
		for _, gap := range result.State.Gaps {
			out.line("- %s: %s", string(gap.Kind), gap.Reason)
		}
	}
	if len(result.Coverage) > 0 {
		out.line("\nCoverage (OWASP Kubernetes Top 10):")
		out.table(func(table *printer) {
			for _, item := range result.Coverage {
				table.line("%s\t%s\t%s\t%d findings", item.Category.ID, item.Category.Title, coverageLabels[item.Status], item.Findings)
			}
		})
	}
	if len(result.Workloads) > 0 {
		out.line("\nHighest risk workloads:")
		out.table(func(table *printer) {
			for index, item := range result.Workloads {
				if index == topRows || item.Score == 0 {
					break
				}
				exposure := ""
				if item.InternetExposed {
					exposure = "external entry point"
				}
				table.line("%d/100\t%s\t%d findings\t%s", item.Score, resourceName(item.Resource), item.Findings, exposure)
			}
		})
	}
	if network := result.Network; network != nil {
		out.line("\nNetwork reachability (policy intent):")
		if network.NotAssessed != "" {
			out.line("Not assessed. %s", network.NotAssessed)
		} else {
			out.line("%d workloads, %d with ingress isolation, %d with an external entry point, %d permitted connections", network.WorkloadsCount, network.IsolatedCount, network.ExposedCount, network.TotalEdges)
		}
	}
	if report := result.Insights; report != nil {
		out.line("\nML insights (observations, not findings):")
		for _, population := range report.Populations {
			if !population.Trained {
				out.line("%s: not run. %s", population.Name, population.Reason)
			}
		}
		for _, insight := range report.Insights {
			drivers := make([]string, 0, len(insight.Drivers))
			for _, driver := range insight.Drivers {
				drivers = append(drivers, fmt.Sprintf("%s %g (typical %g)", driver.Feature, driver.Value, driver.Typical))
			}
			out.line("- %s scores %.2f: %s", resourceName(insight.Resource), insight.Score, strings.Join(drivers, ", "))
		}
	}
	return out.finish("posture")
}

func renderImages(writer io.Writer, scan *domain.ImageScan) error {
	if scan == nil {
		return nil
	}
	out := &printer{writer: writer}
	out.line("\nImages: %d", len(scan.Images))
	if !scan.Database.UpdatedAt.IsZero() {
		out.line("Vulnerability data: %s, updated %s", scan.Database.Source, scan.Database.UpdatedAt.Format("2006-01-02 15:04 MST"))
	}
	if scan.Database.Stale {
		out.line("Warning: the vulnerability data is old. Run kubehunt db update.")
	}
	for _, warning := range scan.Database.Warnings {
		out.line("Warning: %s", warning)
	}
	for _, image := range scan.Images {
		out.line("\n%s", image.Reference)
		if image.Error != "" {
			out.line("Not assessed: %s", image.Error)
			continue
		}
		if image.OS != "" {
			out.line("System: %s", image.OS)
		}
		out.line("%d packages, %d vulnerabilities", image.Packages, len(image.Vulnerabilities))
		if image.Hidden > 0 {
			out.line("%d vulnerabilities without a fixed version are hidden", image.Hidden)
		}
		for _, note := range image.NotAssessed {
			out.line("Not assessed: %s", note)
		}
		if len(image.Vulnerabilities) == 0 {
			continue
		}
		out.table(func(table *printer) {
			table.line("SEVERITY\tCVSS\tID\tPACKAGE\tVERSION\tFIXED IN\tEXPLOITED")
			for _, item := range image.Vulnerabilities {
				score, exploited, fixed := "-", "", item.FixedVersion
				if item.CVSS > 0 {
					score = fmt.Sprintf("%.1f", item.CVSS)
				}
				if item.KnownExploited {
					exploited = "KEV"
				} else if item.EPSS >= 0.01 {
					exploited = fmt.Sprintf("EPSS %.0f%%", item.EPSS*100)
				}
				if fixed == "" {
					fixed = "no fix"
				}
				table.line("%s\t%s\t%s\t%s\t%s\t%s\t%s", strings.ToUpper(string(item.Severity)), score, item.ID, item.Package, item.Version, fixed, exploited)
			}
		})
	}
	return out.finish("images")
}

func renderCode(writer io.Writer, scan *domain.CodeScan) error {
	if scan == nil {
		return nil
	}
	out := &printer{writer: writer}
	out.line("\nCode: %d files, %d issues, %d suppressed", scan.Files, len(scan.Findings), scan.Suppressed)
	for _, finding := range scan.Findings {
		out.line("\n%s %s %s", strings.ToUpper(string(finding.Severity)), finding.RuleID, finding.Title)
		out.line("%s:%d (%s, %s confidence)", finding.Path, finding.Line, finding.CWE, finding.Confidence)
		if finding.Snippet != "" {
			out.line("  %s", finding.Snippet)
		}
		out.line("%s", finding.Message)
		for _, step := range finding.Trace {
			out.line("  line %d: %s", step.Line, step.Message)
		}
		out.line("Fix: %s", finding.Remediation)
	}
	if len(scan.Skipped) > 0 {
		out.line("\nSkipped files:")
		for _, item := range scan.Skipped {
			out.line("- %s: %s", item.Path, item.Reason)
		}
	}
	return out.finish("code")
}
