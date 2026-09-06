package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWorkflowProviderStructuredResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("invalid request")
		}
		var payload chatCompletionRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if payload.MaxCompletionTokens != 1200 || !strings.Contains(payload.Messages[1].Content, "review-task") {
			t.Error("lost bounds or instructions")
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"analysis\":\"Uncertain\",\"paths\":[]}"}}],"usage":{"total_tokens":42}}`))
	}))
	defer server.Close()
	out, err := NewOpenAICompatibleClient().AnalyzeWorkflow(context.Background(), server.URL+"/v1", "test", "test-key", "review-task", "{}")
	if err != nil || out.Analysis != "Uncertain" || out.Tokens == nil || *out.Tokens != 42 {
		t.Fatalf("%+v %v", out, err)
	}
}
func TestWorkflowProviderRejectsUnsafeURLs(t *testing.T) {
	for _, url := range []string{"http://example.com", "https://user:pass@example.com", "https://example.com?key=x", "https://example.com#x", "file:///tmp/test"} {
		if ValidateWorkflowEndpoint(url) == nil {
			t.Errorf("accepted %s", url)
		}
	}
}
func TestWorkflowProviderRejectsRedirectAndMalformedOutput(t *testing.T) {
	for _, body := range []string{`{"choices":[]}`, `{"choices":[{"message":{"content":"not json"}}]}`, strings.Repeat("x", 129<<10)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
		_, err := NewOpenAICompatibleClient().AnalyzeWorkflow(context.Background(), server.URL, "test", "test-key", "task", "{}")
		server.Close()
		if err == nil {
			t.Fatal("accepted invalid response")
		}
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed credential-bearing redirect") }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) }))
	defer redirect.Close()
	if _, err := NewOpenAICompatibleClient().AnalyzeWorkflow(context.Background(), redirect.URL, "test", "test-key", "task", "{}"); err == nil {
		t.Fatal("accepted redirect")
	}
}
