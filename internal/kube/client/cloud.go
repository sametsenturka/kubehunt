package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// CloudAccess describes an in-process cloud cluster connection. Secret
// material fields carry json:"-" so they are never persisted into snapshots.
type CloudAccess struct {
	Provider   string `json:"provider"`
	ClusterID  string `json:"clusterId"` // EKS ARN
	Name       string `json:"name"`      // cluster short name (for x-amz-eks-cluster-name)
	Region     string `json:"region"`
	Endpoint   string `json:"endpoint"` // authoritative endpoint from cloud DescribeCluster
	CACertData []byte `json:"caCertData,omitempty"`

	// CloudAccount DB row id and CloudCluster DB row id (for resolving stored secrets).
	CloudAccountID int64 `json:"cloudAccountId,omitempty"`
	CloudClusterID int64 `json:"cloudClusterId,omitempty"`

	// Auth selection (non-secret configuration).
	RoleARN         string `json:"roleArn,omitempty"`
	RoleSessionName string `json:"roleSessionName,omitempty"`
	AccessKeyID     string `json:"accessKeyId,omitempty"`

	// References (env:... or file:...) and resolved values kept memory-only.
	ExternalIDRef      string `json:"externalIdRef,omitempty"`
	SecretAccessKeyRef string `json:"secretAccessKeyRef,omitempty"`
	SessionTokenRef    string `json:"sessionTokenRef,omitempty"`
	ExternalID         string `json:"-"`
	SecretAccessKey    string `json:"-"`
	SessionToken       string `json:"-"`

	// ReferencedRoleARNs are IAM roles referenced by IRSA SAs or Pod Identity
	// associations, for optional IAM policy enrichment by cloud collectors.
	ReferencedRoleARNs []string          `json:"-"`
	Parameters         map[string]string `json:"parameters,omitempty"`
	SecretsDir         string            `json:"-"`
}

// CloudTokenMinter mints a short-lived Kubernetes bearer token for a cloud
// cluster without spawning a CLI process.
type CloudTokenMinter interface {
	MintToken(ctx context.Context, access CloudAccess) (token string, expiry time.Time, err error)
}

func (provider DefaultProvider) connectCloud(ctx context.Context, access *CloudAccess) (Connection, error) {
	if access == nil {
		return Connection{}, fmt.Errorf("cloud access is nil")
	}
	if err := validateClusterTransport(access.Endpoint, false); err != nil {
		return Connection{}, fmt.Errorf("validate cloud endpoint: %w", err)
	}
	if provider.CloudTokens == nil {
		return Connection{}, fmt.Errorf("no cloud token minter is configured for provider %q", access.Provider)
	}
	endpointURL, _ := url.Parse(access.Endpoint)
	expectedHost := strings.ToLower(endpointURL.Hostname())

	restConfig := &rest.Config{
		Host: access.Endpoint,
		TLSClientConfig: rest.TLSClientConfig{
			CAData: access.CACertData,
		},
		// Never route cloud credentials through a proxy.
		Proxy: nil,
		Dial:  guardedCloudDial(endpointURL.Host, false),
	}
	restConfig.WrapTransport = cloudTokenWrap(provider.CloudTokens, *access)
	configureREST(restConfig)
	// Wrap redirect rejection outside readOnlyTransport so http.Client sees an
	// error and never follows a 3xx Location to another host with credentials.
	innerWrap := restConfig.WrapTransport
	restConfig.WrapTransport = func(base http.RoundTripper) http.RoundTripper {
		return noRedirectTransport{next: innerWrap(base)}
	}
	// Endpoint binding: the dialed host must equal the cloud-reported endpoint.
	dialed, _ := url.Parse(restConfig.Host)
	if !strings.EqualFold(dialed.Hostname(), expectedHost) {
		return Connection{}, fmt.Errorf("cloud endpoint binding mismatch: expected %s", expectedHost)
	}

	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return Connection{}, fmt.Errorf("create cloud Kubernetes client: %w", err)
	}
	name := access.Name
	if name == "" {
		name = access.ClusterID
	}
	return Connection{
		Client:      clientset,
		ContextName: access.Provider + ":" + name,
		ClusterName: name,
		Server:      access.Endpoint,
	}, nil
}

func cloudTokenWrap(minter CloudTokenMinter, access CloudAccess) func(http.RoundTripper) http.RoundTripper {
	source := &refreshingTokenSource{clock: time.Now}
	return func(base http.RoundTripper) http.RoundTripper {
		return &refreshingTokenTransport{base: base, source: source, mint: func(ctx context.Context) (string, time.Time, error) {
			return minter.MintToken(ctx, access)
		}}
	}
}

type refreshingTokenSource struct {
	mu     sync.Mutex
	token  string
	expiry time.Time
	clock  func() time.Time
}

// token returns (token, fresh, err). When force is false a cached token with at
// least 2 minutes remaining is reused; otherwise one token mint is shared by all
// concurrent callers.
func (s *refreshingTokenSource) get(ctx context.Context, mint func(context.Context) (string, time.Time, error), force bool) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	if !force && s.token != "" && now.Before(s.expiry.Add(-2*time.Minute)) {
		return s.token, false, nil
	}
	tok, exp, err := mint(ctx)
	if err != nil {
		return "", false, err
	}
	if tok == "" {
		return "", false, fmt.Errorf("cloud token minter returned an empty token")
	}
	if exp.IsZero() {
		exp = now.Add(15 * time.Minute)
	}
	s.token, s.expiry = tok, exp
	return tok, true, nil
}

func (s *refreshingTokenSource) invalidate(expected string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == expected {
		s.token = ""
	}
}

type refreshingTokenTransport struct {
	base   http.RoundTripper
	source *refreshingTokenSource
	mint   func(context.Context) (string, time.Time, error)
}

func (transport *refreshingTokenTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		token, fresh, err := transport.source.get(request.Context(), transport.mint, attempt > 0)
		if err != nil {
			return nil, sanitizeTokenError(err)
		}
		cloned := request.Clone(request.Context())
		cloned.Header.Set("Authorization", "Bearer "+token)
		response, err := transport.base.RoundTrip(cloned)
		if err != nil {
			return nil, sanitizeTokenError(err)
		}
		if response.StatusCode == http.StatusUnauthorized && !fresh && attempt == 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
			response.Body.Close()
			transport.source.invalidate(token)
			continue
		}
		return response, nil
	}
	return nil, fmt.Errorf("cloud token authentication failed")
}

type noRedirectTransport struct {
	next http.RoundTripper
}

func (transport noRedirectTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.next.RoundTrip(request)
	if err == nil && response != nil && response.StatusCode >= 300 && response.StatusCode < 400 {
		locationHost := ""
		if loc := response.Header.Get("Location"); loc != "" {
			if parsed, parseErr := url.Parse(loc); parseErr == nil {
				locationHost = parsed.Hostname()
			}
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
		response.Body.Close()
		if locationHost != "" {
			return nil, fmt.Errorf("KubeHunt cloud read-only policy refused HTTP redirect (status %d) to host %s", response.StatusCode, locationHost)
		}
		return nil, fmt.Errorf("KubeHunt cloud read-only policy refused HTTP redirect (status %d)", response.StatusCode)
	}
	return response, err
}

// guardedCloudDial resolves and checks every candidate IP before dialing, and
// dials the verified IP literal so DNS rebinding between check and dial cannot
// redirect a request to cloud metadata services. TLS SNI/ServerName comes from
// rest.Config.Host and is unaffected.
func guardedCloudDial(_ string, allowLoopback bool) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address")
		}
		var ips []net.IP
		if parsed := net.ParseIP(host); parsed != nil {
			ips = []net.IP{parsed}
		} else {
			addresses, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
			if lookupErr != nil || len(addresses) == 0 {
				return nil, fmt.Errorf("cannot resolve Kubernetes API endpoint host")
			}
			for _, entry := range addresses {
				ips = append(ips, entry.IP)
			}
		}
		for _, ip := range ips {
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || (!allowLoopback && ip.IsLoopback()) {
				return nil, fmt.Errorf("Kubernetes API endpoint resolved to a forbidden link-local or loopback address")
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
}

func sanitizeTokenError(err error) error {
	return fmt.Errorf("%s", sanitizeURLString(err.Error()))
}

func sanitizeURLString(text string) string {
	// Strip query strings on embedded URLs so presigned X-Amz-Signature values
	// never surface in errors.
	fields := strings.Fields(text)
	for i, field := range fields {
		if idx := strings.Index(field, "://"); idx > 0 {
			trimmed := strings.TrimRight(field, ")]},")
			if parsed, err := url.Parse(trimmed); err == nil {
				parsed.RawQuery, parsed.Fragment, parsed.User = "", "", nil
				fields[i] = strings.Replace(field, trimmed, parsed.String(), 1)
			}
		}
	}
	return strings.Join(fields, " ")
}

// validateExecCredential enforces a binary basename and flag/env allowlist on
// kubeconfig exec credentials even when --allow-exec-credential is set.
func validateExecCredential(exec *clientcmdapi.ExecConfig) error {
	if exec == nil || exec.Command == "" {
		return fmt.Errorf("exec credential command is empty")
	}
	base := strings.ToLower(filepath.Base(exec.Command))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "aws":
		foundToken := false
		for i := 0; i+1 < len(exec.Args); i++ {
			if exec.Args[i] == "eks" && exec.Args[i+1] == "get-token" {
				foundToken = true
				break
			}
		}
		if !foundToken {
			return fmt.Errorf("exec credential command %q is only allowed with eks get-token arguments", exec.Command)
		}
	case "kubelogin":
		firstPositional := ""
		for _, arg := range exec.Args {
			if !strings.HasPrefix(arg, "-") {
				firstPositional = arg
				break
			}
		}
		if firstPositional != "get-token" {
			return fmt.Errorf("exec credential kubelogin is only allowed with get-token")
		}
	case "gke-gcloud-auth-plugin":
		for _, arg := range exec.Args {
			if !strings.HasPrefix(arg, "-") {
				return fmt.Errorf("exec credential gke-gcloud-auth-plugin only accepts flags, got %q", arg)
			}
		}
	default:
		return fmt.Errorf("exec credential binary %q is not on the allowlist (aws, gke-gcloud-auth-plugin, kubelogin)", exec.Command)
	}
	for _, env := range exec.Env {
		name := strings.ToUpper(env.Name)
		if name == "LD_PRELOAD" || name == "LD_LIBRARY_PATH" || strings.HasPrefix(name, "DYLD_") ||
			name == "KUBECONFIG" || name == "HOME" || name == "USERPROFILE" ||
			name == "AWS_ENDPOINT_URL" || strings.HasPrefix(name, "AWS_ENDPOINT_URL_") {
			return fmt.Errorf("exec credential environment variable %q is not allowed", env.Name)
		}
	}
	return nil
}
