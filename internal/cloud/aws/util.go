package aws

import (
	"encoding/base64"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/domain"
)

const maxListPages = 100

func encodeRawURLBase64(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func copyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func sortedCopyStrings(in []string) []string {
	out := copyStrings(in)
	sort.Strings(out)
	return out
}

func dedupSortedStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func copyStringMap(in map[string]string, nonNil bool) map[string]string {
	if len(in) == 0 {
		if nonNil {
			return map[string]string{}
		}
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func formatOrEmpty(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func majorMinor(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return version
	}
	return parts[0] + "." + parts[1]
}

func apiErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var apiErr interface{ ErrorCode() string }
	if errors.As(err, &apiErr) && apiErr != nil {
		return apiErr.ErrorCode()
	}
	return ""
}

func isAPIErrorCode(err error, codes ...string) bool {
	code := apiErrorCode(err)
	for _, c := range codes {
		if code == c {
			return true
		}
	}
	return false
}

// formatGapReason builds a short, sanitized reason string containing the AWS
// operation and smithy error code (e.g. AccessDenied), never raw URLs or query strings.
func formatGapReason(api string, err error) string {
	if err == nil {
		return api + " failed"
	}
	safe := cloud.SanitizeText(cloud.SanitizeError(err))
	fields := strings.Fields(safe)
	clean := make([]string, 0, len(fields))
	for _, f := range fields {
		lower := strings.ToLower(f)
		if strings.Contains(f, "://") || strings.Contains(lower, "x-amz-") || strings.Contains(f, "k8s-aws-v1.") {
			continue
		}
		clean = append(clean, f)
	}
	detail := strings.Join(clean, " ")
	if idx := strings.IndexAny(detail, "\r\n"); idx >= 0 {
		detail = detail[:idx]
	}
	code := apiErrorCode(err)
	reason := api
	if code != "" {
		reason += " (" + code + ")"
	}
	if detail != "" {
		// Strip the smithy SDK operation prefix ("operation error EKS: Describe...") if verbose.
		if len(detail) > 160 {
			detail = detail[:160]
		}
		reason += ": " + detail
	}
	return reason
}

// dedupGaps collapses gaps by Kind (keeping the first reason) so callers and
// engine.capabilityKinds see one blocking gap per failed API family.
func dedupGaps(gaps []domain.CloudCollectionGap) []domain.CloudCollectionGap {
	if len(gaps) == 0 {
		return nil
	}
	seen := make(map[domain.ResourceKind]struct{}, len(gaps))
	out := make([]domain.CloudCollectionGap, 0, len(gaps))
	for _, g := range gaps {
		if _, ok := seen[g.Kind]; ok {
			continue
		}
		seen[g.Kind] = struct{}{}
		out = append(out, g)
	}
	return out
}

func blockingGap(kind domain.ResourceKind, reason string) domain.CloudCollectionGap {
	return domain.CloudCollectionGap{
		Kind:     kind,
		Provider: "aws",
		Reason:   reason,
		Impact:   "blocking",
	}
}
