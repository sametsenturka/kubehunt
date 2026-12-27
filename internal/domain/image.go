package domain

import "strings"

// Repository removes the tag and the digest from an image reference. A new tag
// of the same image is the same object.
func Repository(reference string) string {
	name, _, _ := strings.Cut(reference, "@")
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name = name[:colon]
	}
	return name
}
