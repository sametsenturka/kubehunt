package web

import (
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var addresses = regexp.MustCompile(`(?:href|data-url|src)="([^"]*)"`)

// TestEveryLinkWorks follows every address on every page once.
func TestEveryLinkWorks(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("one request after the other, so there is no race to find")
	}
	console, people := newAccounts(t, everyone)
	console.history(t, 8, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 2})
	admin := people["admin"]
	admin.enter(t)
	// One example of each kind of address is enough: the path without numbers,
	// and the names of its parameters.
	numbers := regexp.MustCompile(`[0-9a-f]{24}|\d+`)
	kind := func(address string) string {
		path, query, _ := strings.Cut(address, "?")
		names := []string{numbers.ReplaceAllString(path, "0")}
		if strings.Contains(path, "/widgets/") {
			return names[0]
		}
		for _, pair := range strings.Split(query, "&") {
			name, _, _ := strings.Cut(pair, "=")
			names = append(names, name)
		}
		slices.Sort(names[1:])
		return strings.Join(slices.Compact(names), " ")
	}
	seen, queue := map[string]bool{}, []string{"/", "/?cluster=production", "/settings/keys", "/account/password"}
	for index := 0; index < len(queue); index++ {
		answer := admin.get(queue[index])
		if answer.Code >= 400 {
			t.Errorf("%s = %d", queue[index], answer.Code)
			continue
		}
		if !strings.HasPrefix(answer.Header().Get("Content-Type"), "text/html") {
			continue
		}
		for _, match := range addresses.FindAllStringSubmatch(answer.Body.String(), -1) {
			address, _, _ := strings.Cut(html.UnescapeString(match[1]), "#")
			if strings.HasPrefix(address, "//") {
				t.Errorf("%s has the address %s, which leaves the console", queue[index], address)
				continue
			}
			if !strings.HasPrefix(address, "/") || seen[kind(address)] {
				continue
			}
			seen[kind(address)] = true
			queue = append(queue, address)
		}
	}
	if len(queue) < 100 {
		t.Errorf("only %d addresses", len(queue))
	}
	t.Logf("%d addresses", len(queue))
}
