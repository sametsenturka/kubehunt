package aws

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

const (
	eksTokenPrefix       = "k8s-aws-v1."
	eksPresignExpires    = 60 * time.Second
	eksTokenTTL          = 15 * time.Minute
	eksClusterNameHeader = "x-amz-eks-cluster-name"
)

type stsPresigner interface {
	PresignGetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.PresignOptions)) (*v4.PresignedHTTPRequest, error)
}

type stsClientFunc func(cfg awssdk.Config) *sts.Client

// TokenMinterOption customizes a TokenMinter (mainly for tests or prebuilt config).
type TokenMinterOption func(*TokenMinter)

// WithTokenMinterConfig pins a prebuilt awssdk.Config (Region and credentials)
// instead of resolving credentials from CloudAccess via BuildConfig.
func WithTokenMinterConfig(cfg awssdk.Config) TokenMinterOption {
	return func(m *TokenMinter) {
		m.fixedConfig = &cfg
	}
}

// TokenMinter mints in-process EKS bearer tokens via presigned STS GetCallerIdentity.
// Implements kubeclient.CloudTokenMinter.
type TokenMinter struct {
	fixedConfig *awssdk.Config
	stsClientFn stsClientFunc
	presignerFn func(c *sts.Client) stsPresigner
	configFn    func(ctx context.Context, access kubeclient.CloudAccess) (awssdk.Config, error)
}

// NewTokenMinter constructs a TokenMinter. Zero arguments use BuildConfig and a
// regional STS client derived from the CloudAccess spec.
func NewTokenMinter(opts ...TokenMinterOption) *TokenMinter {
	m := &TokenMinter{
		stsClientFn: func(cfg awssdk.Config) *sts.Client {
			region := cfg.Region
			return sts.NewFromConfig(cfg, func(o *sts.Options) { o.Region = region })
		},
		presignerFn: func(c *sts.Client) stsPresigner {
			return sts.NewPresignClient(c)
		},
		configFn: BuildConfig,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

// MintToken returns "k8s-aws-v1." + base64.RawURLEncoding(presignedSTSURL) valid for
// 15 minutes, signing x-amz-eks-cluster-name into the presigned URL (X-Amz-Expires=60).
func (m *TokenMinter) MintToken(ctx context.Context, access kubeclient.CloudAccess) (string, time.Time, error) {
	clusterName := ClusterNameFromAccess(access)
	if clusterName == "" {
		return "", time.Time{}, errors.New("cannot mint EKS token: cluster name is empty (set Name or a cluster ARN in ClusterID)")
	}
	var cfg awssdk.Config
	if m.fixedConfig != nil {
		cfg = *m.fixedConfig
		if access.Region != "" {
			cfg.Region = access.Region
		}
	} else {
		if strings.TrimSpace(access.Region) == "" {
			return "", time.Time{}, errors.New("cannot mint EKS token: region is empty")
		}
		built, err := m.configFn(ctx, access)
		if err != nil {
			return "", time.Time{}, errors.New("cannot load AWS credentials for EKS token: " + cloud.SanitizeError(err))
		}
		cfg = built
	}
	if cfg.Region == "" {
		return "", time.Time{}, errors.New("cannot mint EKS token: region is empty")
	}

	stsClient := m.stsClientFn(cfg)
	presigner := m.presignerFn(stsClient)
	out, err := presigner.PresignGetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}, func(o *sts.PresignOptions) {
		// Prevent SigV4 header hoisting from moving x-amz-eks-cluster-name into the
		// URL query string: EKS requires it signed in X-Amz-SignedHeaders.
		inner := o.Presigner
		if inner == nil {
			inner = v4.NewSigner()
		}
		o.Presigner = disableHoistPresigner{inner: inner}
		o.ClientOptions = append(o.ClientOptions, func(opts *sts.Options) {
			opts.APIOptions = append(opts.APIOptions,
				injectHeader(eksClusterNameHeader, clusterName),
				injectQueryParam("X-Amz-Expires", strconv.FormatInt(int64(eksPresignExpires/time.Second), 10)),
			)
		})
	})
	if err != nil || out == nil || out.URL == "" {
		if err == nil {
			err = errors.New("STS presign returned an empty URL")
		}
		return "", time.Time{}, formatTokenMintError(err)
	}
	token := eksTokenPrefix + encodeRawURLBase64(out.URL)
	return token, time.Now().Add(eksTokenTTL), nil
}

func formatTokenMintError(err error) error {
	safe := cloud.SanitizeError(err)
	lower := strings.ToLower(safe)
	// Defense in depth: never emit any URL-shaped fragment from an STS error.
	for _, field := range strings.Fields(safe) {
		if strings.Contains(field, "://") || strings.Contains(strings.ToLower(field), "x-amz-signature") {
			safe = strings.ReplaceAll(safe, field, "[redacted-url]")
		}
	}
	msg := "mint EKS STS token failed: " + safe
	if strings.Contains(lower, "signaturedoesnotmatch") || strings.Contains(lower, "requestexpired") {
		msg += " — check server clock/NTP synchronization (EKS STS signing tolerance ~5m)"
	}
	return errors.New(msg)
}

// ClusterNameFromAccess resolves the EKS cluster short name from access.Name or
// access.ClusterID (either ".../cluster/<name>" or a plain ARN/name).
func ClusterNameFromAccess(access kubeclient.CloudAccess) string {
	if name := strings.TrimSpace(access.Name); name != "" {
		return name
	}
	id := strings.TrimSpace(access.ClusterID)
	if id == "" {
		return ""
	}
	if idx := strings.Index(id, "/cluster/"); idx >= 0 {
		return strings.TrimSuffix(id[idx+len("/cluster/"):], "/")
	}
	if idx := strings.LastIndex(id, "/"); idx >= 0 {
		return id[idx+1:]
	}
	return id
}

// injectHeader adds a header during the Build step (after other build middleware
// but before Finalize, where SigV4 signing and presigning run).
type disableHoistPresigner struct {
	inner v4.HTTPPresigner
}

func (p disableHoistPresigner) PresignHTTP(
	ctx context.Context, credentials awssdk.Credentials, r *http.Request,
	payloadHash string, service string, region string, signingTime time.Time,
	optFns ...func(*v4.SignerOptions),
) (string, http.Header, error) {
	optFns = append(optFns, func(o *v4.SignerOptions) { o.DisableHeaderHoisting = true })
	return p.inner.PresignHTTP(ctx, credentials, r, payloadHash, service, region, signingTime, optFns...)
}

func injectHeader(key, value string) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Build.Add(middleware.BuildMiddlewareFunc("kubehunt-inject-"+strings.ToLower(key), func(
			ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler,
		) (middleware.BuildOutput, middleware.Metadata, error) {
			if req, ok := in.Request.(*smithyhttp.Request); ok && req != nil {
				req.Header.Set(key, value)
			}
			return next.HandleBuild(ctx, in)
		}), middleware.After)
	}
}

func injectQueryParam(key, value string) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Build.Add(middleware.BuildMiddlewareFunc("kubehunt-query-"+strings.ToLower(key), func(
			ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler,
		) (middleware.BuildOutput, middleware.Metadata, error) {
			if req, ok := in.Request.(*smithyhttp.Request); ok && req != nil {
				q := req.URL.Query()
				q.Set(key, value)
				req.URL.RawQuery = q.Encode()
			}
			return next.HandleBuild(ctx, in)
		}), middleware.After)
	}
}

var _ kubeclient.CloudTokenMinter = (*TokenMinter)(nil)
