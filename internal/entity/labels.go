package entity

import (
	"strings"

	"github.com/sametsenturka/kubehunt/internal/sast"
)

const (
	// Redacted stands for a value that looks like a secret.
	Redacted = "[redacted]"

	longestLabel = 256
)

// shown returns the labels or annotations that the catalog keeps. A value that
// looks like a credential is never stored.
func shown(values map[string]string) map[string]string {
	result := make(map[string]string, len(values))
	for name, value := range values {
		if sast.LooksSecret(name, value) {
			value = Redacted
		}
		if len(value) > longestLabel {
			value = strings.ToValidUTF8(value[:longestLabel], "") + "…"
		}
		result[name] = value
	}
	return result
}
