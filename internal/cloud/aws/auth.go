package aws

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

const (
	cloudHTTPTimeout        = 20 * time.Second
	assumeRoleDuration      = 3600 * time.Second
	defaultRoleSessionName  = "kubehunt-scan"
	maxRoleSessionNameBytes = 64
)

// BuildConfig constructs an in-process AWS SDK v2 configuration for spec.
// Never spawns the aws CLI. Credential resolution order:
//  1. Static keys when both AccessKeyID and SecretAccessKey are set (SessionToken optional).
//  2. Default SDK chain (env, shared config, IRSA/Pod Identity, EC2 instance profile via IMDS).
//  3. Optional cross-account AssumeRole via a regional STS endpoint with cached credentials.
func BuildConfig(ctx context.Context, access kubeclient.CloudAccess) (awssdk.Config, error) {
	region := strings.TrimSpace(access.Region)
	if region == "" {
		return awssdk.Config{}, errors.New("aws region is required")
	}

	httpClient := &http.Client{
		Timeout: cloudHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Refuse cross-host redirects so signed Authorization headers never leak.
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	opts := []func(*config.LoadOptions) error{
		config.WithRegion(region),
		config.WithHTTPClient(httpClient),
		config.WithRetryMaxAttempts(3),
		config.WithRetryMode(awssdk.RetryModeStandard),
	}
	if access.AccessKeyID != "" && access.SecretAccessKey != "" {
		opts = append(opts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(access.AccessKeyID, access.SecretAccessKey, access.SessionToken),
		))
	}

	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return awssdk.Config{}, errors.New(cloud.SanitizeError(err))
	}

	if access.RoleARN != "" {
		// Always use a regional STS client (never global sts.amazonaws.com).
		stsClient := sts.NewFromConfig(cfg, func(o *sts.Options) { o.Region = region })
		assumeOpts := func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = sanitizeRoleSessionName(access.RoleSessionName)
			o.Duration = assumeRoleDuration
			if access.ExternalID != "" {
				// ExternalID is never logged or included in error messages.
				o.ExternalID = awssdk.String(access.ExternalID)
			}
		}
		provider := stscreds.NewAssumeRoleProvider(stsClient, access.RoleARN, assumeOpts)
		cfg.Credentials = awssdk.NewCredentialsCache(provider)
	}
	return cfg, nil
}

// sanitizeRoleSessionName restricts session names to AWS STS safe characters
// ([A-Za-z0-9_+=,.@-]) and caps length at 64. Never contains secrets.
func sanitizeRoleSessionName(raw string) string {
	if raw == "" {
		return defaultRoleSessionName
	}
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case strings.ContainsRune("_+=,.@-", r):
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= maxRoleSessionNameBytes {
			break
		}
	}
	s := b.String()
	if s == "" {
		return defaultRoleSessionName
	}
	return s
}
