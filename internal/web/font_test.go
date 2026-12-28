package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestFontComesFromTheProgram(t *testing.T) {
	console, _ := newAccounts(t, everyone)
	style := get(t, console.handler, "/static/app.css").Body.String()
	files := regexp.MustCompile(`url\("([^"]+\.woff2)"\)`).FindAllStringSubmatch(style, -1)
	if len(files) != 2 {
		t.Fatalf("the stylesheet names %d font files, want 2", len(files))
	}
	for _, file := range files {
		answer := get(t, console.handler, "/static/"+file[1])
		if answer.Code != http.StatusOK || !strings.HasPrefix(answer.Body.String(), "wOF2") {
			t.Errorf("%s: %d, and it is not a font", file[1], answer.Code)
		}
		if answer.Header().Get("Content-Type") != "font/woff2" || answer.Header().Get("Cache-Control") != "max-age=604800" {
			t.Errorf("%s has the headers %v", file[1], answer.Header())
		}
	}
	if answer := get(t, console.handler, "/static/app.css"); answer.Header().Get("Cache-Control") != "no-cache" {
		t.Error("the stylesheet must stay without a lifetime")
	}
	if !strings.Contains(get(t, console.handler, "/login").Body.String(), `href="/static/figtree-latin.woff2"`) {
		t.Error("the sign-in page does not preload the font")
	}
}
