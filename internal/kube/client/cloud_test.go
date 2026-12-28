package client

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

type minterFunc func(context.Context, CloudAccess) (string, time.Time, error)

func (f minterFunc) MintToken(ctx context.Context, a CloudAccess) (string, time.Time, error) {
	return f(ctx, a)
}

type cloudRTFunc func(*http.Request) (*http.Response, error)

func (f cloudRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloudTransportAndGuards(t *testing.T) {
	guard := guardedCloudDial("ignored", false)
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:80", "[fd00:ec2::254]:80"} {
		if _, err := guard(context.Background(), "tcp", addr); err == nil {
			t.Fatalf("guarded dial allowed %s", addr)
		}
	}

	mintCount := atomic.Int32{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer cloud-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"Version","apiVersion":"v1","gitVersion":"v1.35.0","major":"1","minor":"35"}`))
	}))
	defer server.Close()

	restCfg := &rest.Config{
		Host: server.URL,
		TLSClientConfig: rest.TLSClientConfig{
			CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
		},
	}
	minter := minterFunc(func(context.Context, CloudAccess) (string, time.Time, error) {
		mintCount.Add(1)
		return "cloud-tok", time.Now().Add(15 * time.Minute), nil
	})
	restCfg.WrapTransport = cloudTokenWrap(minter, CloudAccess{})
	configureREST(restCfg)
	clientset, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientset.Discovery().ServerVersion(); err != nil {
		t.Fatalf("cloud GET through readOnlyTransport failed: %v", err)
	}
	postErr := clientset.CoreV1().RESTClient().Post().Resource("pods").Namespace("default").Body([]byte("{}")).Do(context.Background()).Error()
	if postErr == nil || !strings.Contains(postErr.Error(), "read-only policy") {
		t.Fatalf("POST not blocked by readOnlyTransport: %v", postErr)
	}
	if mintCount.Load() == 0 {
		t.Fatal("token minter never called")
	}
	if _, err := (DefaultProvider{}).Connect(context.Background(), Options{Cloud: &CloudAccess{Provider: "aws", Endpoint: server.URL}}); err == nil {
		t.Fatal("nil CloudTokens accepted for cloud Connect")
	}
	if _, err := (DefaultProvider{CloudTokens: minter}).Connect(context.Background(), Options{Cloud: &CloudAccess{Provider: "aws", Endpoint: "http://insecure.example.com"}}); err == nil {
		t.Fatal("http endpoint accepted for cloud Connect")
	}
}

func TestNoRedirectAndTokenRetry(t *testing.T) {
	attackerHits := atomic.Int32{}
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()
	rt := noRedirectTransport{next: cloudRTFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{attacker.URL + "/steal?token=secret"}}, Body: http.NoBody}, nil
	})}
	_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://cluster.example/api", nil))
	if err == nil || attackerHits.Load() != 0 {
		t.Fatalf("redirect not refused or attacker hit: err=%v hits=%d", err, attackerHits.Load())
	}

	mintN := 0
	freshCalls := 0
	trFresh := &refreshingTokenTransport{
		base: cloudRTFunc(func(req *http.Request) (*http.Response, error) {
			freshCalls++
			return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: http.NoBody}, nil
		}),
		source: &refreshingTokenSource{clock: time.Now},
		mint: func(ctx context.Context) (string, time.Time, error) {
			mintN++
			return "fresh-" + strconv.Itoa(mintN), time.Now().Add(15 * time.Minute), nil
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/v1", nil)
	resp, err := trFresh.RoundTrip(req)
	if err != nil {
		resp.Body.Close()
	}
	if freshCalls != 1 || mintN != 1 {
		t.Fatalf("fresh token retried on 401: calls=%d mints=%d", freshCalls, mintN)
	}

	calls := 0
	src := &refreshingTokenSource{token: "cached-tok", expiry: time.Now().Add(15 * time.Minute), clock: time.Now}
	trCached := &refreshingTokenTransport{
		base: cloudRTFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Header.Get("Authorization") == "Bearer cached-tok" {
				return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: http.NoBody}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
		}),
		source: src,
		mint: func(ctx context.Context) (string, time.Time, error) {
			mintN++
			return "fresh-" + strconv.Itoa(mintN), time.Now().Add(15 * time.Minute), nil
		},
	}
	resp2, err := trCached.RoundTrip(req)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("cached 401 retry failed: err=%v", err)
	}
	resp2.Body.Close()
	if calls != 2 || mintN != 2 {
		t.Fatalf("expected 1 re-mint and 2 calls, got mints=%d calls=%d", mintN, calls)
	}
}

func TestValidateExecCredentialAllowlist(t *testing.T) {
	ok := &clientcmdapi.ExecConfig{Command: "/usr/bin/aws", Args: []string{"eks", "get-token", "--cluster-name", "demo", "--region", "eu-north-1"}}
	if err := validateExecCredential(ok); err != nil {
		t.Fatalf("valid aws exec rejected: %v", err)
	}
	cases := []*clientcmdapi.ExecConfig{
		{Command: "/bin/sh", Args: []string{"-c", "id"}},
		{Command: "aws", Args: []string{"s3", "ls"}},
		{Command: "aws", Args: []string{"eks", "get-token"}, Env: []clientcmdapi.ExecEnvVar{{Name: "AWS_ENDPOINT_URL", Value: "https://evil.example"}}},
		{Command: "kubelogin", Args: []string{"get-token"}, Env: []clientcmdapi.ExecEnvVar{{Name: "LD_PRELOAD", Value: "/tmp/x.so"}}},
	}
	for _, cfg := range cases {
		if err := validateExecCredential(cfg); err == nil {
			t.Fatalf("dangerous exec accepted: %+v", cfg)
		}
	}
}

func TestProxyURLRejected(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/kubeconfig"
	content := `apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://127.0.0.1:6443
    proxy-url: http://127.0.0.1:1
  name: c
contexts:
- context:
    cluster: c
    user: u
  name: ctx
current-context: ctx
users:
- name: u
  user:
    token: test
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := DefaultProvider{}.Connect(context.Background(), Options{Kubeconfig: path})
	if err == nil || !strings.Contains(err.Error(), "proxy-url") {
		t.Fatalf("proxy-url not rejected: %v", err)
	}
}
