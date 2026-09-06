package ai

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAICompatibleClientReturnsEvidenceBoundPaths(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/chat/completions" {
			t.Fatalf("path = %q", request.URL.Path)
		}
		if request.Header.Get("Authorization") != "Bearer test-key" {
			t.Fatalf("authorization = %q", request.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(request.Body)
		if !strings.Contains(string(body), "KSCAN-K02-003") {
			t.Fatalf("terminal output was not sent")
		}
		if !strings.Contains(string(body), `"max_completion_tokens":800`) {
			t.Fatalf("response token limit was not sent: %s", body)
		}
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"{\"paths\":[{\"title\":\"Secret access opportunity\",\"summary\":\"A bound identity may read Secrets.\",\"confidence\":\"medium\",\"steps\":[{\"from\":\"ServiceAccount/app\",\"relationship\":\"may read\",\"to\":\"Secrets\"}],\"evidence\":[\"KSCAN-K02-003\"],\"assumptions\":[\"The identity is compromised.\"]}]}"}}]}`)
	}))
	defer server.Close()
	client := NewOpenAICompatibleClientWithHTTPClient(server.Client())
	response, err := client.Analyze(context.Background(), Request{BaseURL: server.URL + "/v1", Model: "test", APIKey: " test-key\n", TerminalOutput: "HIGH KSCAN-K02-003"})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(response.Paths) != 1 || response.Paths[0].Confidence != "medium" {
		t.Fatalf("response = %#v", response)
	}
}

func TestOpenAICompatibleClientRejectsHallucinatedEvidence(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"{\"paths\":[{\"title\":\"Unsupported\",\"summary\":\"Unsupported\",\"confidence\":\"high\",\"steps\":[{\"from\":\"A\",\"relationship\":\"to\",\"to\":\"B\"}],\"evidence\":[\"not in terminal\"]}]}"}}]}`)
	}))
	defer server.Close()
	client := NewOpenAICompatibleClientWithHTTPClient(server.Client())
	_, err := client.Analyze(context.Background(), Request{BaseURL: server.URL, Model: "test", APIKey: "test-key", TerminalOutput: "known output"})
	if err == nil || !strings.Contains(err.Error(), "exact substring") {
		t.Fatalf("Analyze() error = %v, want evidence validation error", err)
	}
}

func TestChatCompletionsURLRejectsNonLoopbackHTTP(t *testing.T) {
	t.Parallel()
	if _, err := chatCompletionsURL("http://example.com/v1"); err == nil {
		t.Fatal("chatCompletionsURL() error = nil")
	}
	if _, err := chatCompletionsURL("http://127.0.0.1:11434/v1"); err != nil {
		t.Fatalf("chatCompletionsURL() error = %v", err)
	}
}

func TestGroqGPTOSSRequestDisablesReturnedReasoning(t *testing.T) {
	t.Parallel()
	endpoint, err := chatCompletionsURL("https://api.groq.com/openai/v1")
	if err != nil {
		t.Fatalf("chatCompletionsURL() error = %v", err)
	}
	request := chatCompletionRequest{Model: "openai/gpt-oss-20b"}
	if isGroqEndpoint(endpoint) && strings.HasPrefix(request.Model, "openai/gpt-oss-") {
		request.IncludeReasoning = boolPointer(false)
		request.ReasoningEffort = "low"
		request.ResponseFormat = &responseFormat{Type: "json_object"}
	}
	if request.IncludeReasoning == nil || *request.IncludeReasoning || request.ReasoningEffort != "low" || request.ResponseFormat == nil || request.ResponseFormat.Type != "json_object" {
		t.Fatalf("Groq GPT-OSS options = %#v", request)
	}
}

func TestCompactTerminalOutputPrioritizesCriticalAndHighFindingBlocks(t *testing.T) {
	t.Parallel()
	lowBlock := "LOW KSCAN-K01-001\n" + strings.Repeat("low evidence\n", 3000)
	highBlock := "HIGH KSCAN-K02-003\nEvidence:\nhigh evidence\n"
	criticalBlock := "CRITICAL KSCAN-K02-001\nEvidence:\ncritical evidence\n"
	compact := compactTerminalOutput("Cluster: test\n\nFindings: 3\n\n" + lowBlock + "\n" + highBlock + "\n" + criticalBlock)
	if len(compact) > maxAIInputBytes {
		t.Fatalf("compact output size = %d, want <= %d", len(compact), maxAIInputBytes)
	}
	for _, expected := range []string{"Cluster: test", "HIGH KSCAN-K02-003", "CRITICAL KSCAN-K02-001"} {
		if !strings.Contains(compact, expected) {
			t.Fatalf("compact output missing %q", expected)
		}
	}
}

func TestCompactFindingBlockOmitsExplanatoryText(t *testing.T) {
	t.Parallel()
	block := "HIGH KSCAN-K02-003\nResource:\nRoleBinding/read-secrets\n\nEvidence:\nRole permits Secret reads\n\nDescription:\n" + strings.Repeat("long explanation", 500)
	compact := compactFindingBlock(block)
	if strings.Contains(compact, "Description:") || strings.Contains(compact, "long explanation") {
		t.Fatalf("explanatory text was retained: %q", compact)
	}
	if !strings.Contains(compact, "Role permits Secret reads") {
		t.Fatalf("evidence was removed: %q", compact)
	}
}
