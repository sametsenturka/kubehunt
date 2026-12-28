package eks

import (
	"context"
	"strconv"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

const (
	rule301 = "KSCAN-EKS-301"
	rule302 = "KSCAN-EKS-302"
	rule303 = "KSCAN-EKS-303"
	rule401 = "KSCAN-EKS-401"
	rule402 = "KSCAN-EKS-402"
)

func kmsLoggingRules() []rules.Rule {
	kmsCaps := []domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityKMSDescribe}
	clusterCaps := []domain.CapabilityID{domain.CapabilityEKSClusterDescribe}
	return []rules.Rule{
		newOWASPRule(
			rule301,
			"Cluster secrets encryption uses a KMS key in disabled or pending state",
			"An EKS encryption configuration references a KMS key whose state is Disabled, PendingDeletion, PendingReplicaDeletion, or Unavailable. Non-active keys can break Kubernetes secret decryption or key rotation.",
			domain.SeverityHigh,
			owaspK03,
			nil,
			[]string{"EKSCluster"},
			kmsCaps,
			"Restore or re-enable the referenced KMS key if recoverable, and update the EKS encryption configuration to an active customer-managed KMS key.",
			"A non-active KMS envelope key jeopardizes availability of encrypted Kubernetes Secret data and secret management controls.",
			nil,
			func(domain.ClusterState) int { return 1 },
			evaluateEKS301,
		),
		newOWASPRule(
			rule302,
			"Cluster KMS key is an AWS-owned default key (CMK policy not met)",
			"Optional CMK-required policy check (requireCustomerManagedKey=true): flags clusters whose EKS secrets encryption uses default AWS-owned envelope encryption instead of a customer-managed KMS key. Disabled by default so standard EKS posture never fails.",
			domain.SeverityMedium,
			owaspK03,
			nil,
			[]string{"EKSCluster"},
			kmsCaps,
			"Associate a customer-managed symmetric KMS key with the EKS cluster encryption configuration (associate-encryption-config), noting new key versions cannot be removed once enabled.",
			"Using a customer-managed KMS key gives the organization direct key policy, revocation, and audit control over secrets encryption.",
			nil,
			func(state domain.ClusterState) int {
				if state.Cloud.Parameters["requireCustomerManagedKey"] != "true" {
					return 0
				}
				return 1
			},
			evaluateEKS302,
		),
		newOWASPRule(
			rule303,
			"Customer-managed KMS key automatic rotation is disabled",
			"A customer-managed symmetric (SYMMETRIC_DEFAULT, ENCRYPT_DECRYPT) KMS key referenced by EKS secrets encryption has automatic annual key rotation disabled.",
			domain.SeverityLow,
			owaspK03,
			nil,
			[]string{"EKSCluster"},
			kmsCaps,
			"Enable automatic key rotation on the customer-managed KMS keys via kms:EnableKeyRotation unless a documented manual rotation process is enforced.",
			"Disabling automatic rotation extends the cryptographic lifetime of customer-managed encryption keys beyond standard hygiene windows.",
			nil,
			countCustomerSymmetricKeys,
			evaluateEKS303,
		),
		newOWASPRule(
			rule401,
			"EKS control plane audit logging is disabled",
			"The EKS cluster control plane audit log type is not enabled in logging.clusterLogging. Without API audit logs, administrative and Kubernetes API actions cannot be investigated.",
			domain.SeverityMedium,
			owaspK10,
			nil,
			[]string{"EKSCluster"},
			clusterCaps,
			"Enable control plane audit logging via aws eks update-cluster-config --logging '{\"clusterLogging\":[{\"types\":[\"audit\"],\"enabled\":true}]}' and configure CloudWatch retention and review.",
			"Audit logging is fundamental to detecting and investigating unauthorized or anomalous Kubernetes API activity.",
			[]string{"security-hub:EKS.8"},
			func(domain.ClusterState) int { return 1 },
			evaluateEKS401,
		),
		newOWASPRule(
			rule402,
			"EKS API or authenticator control plane logs are disabled",
			"Control plane audit logging is enabled, but the api and/or authenticator log types are disabled, reducing visibility into API requests and authentication failures.",
			domain.SeverityLow,
			owaspK10,
			nil,
			[]string{"EKSCluster"},
			clusterCaps,
			"Enable the api and authenticator log types alongside audit in logging.clusterLogging to support authentication failure analysis and threat hunting.",
			"Missing API or authenticator logs reduce observability of API server behavior and authentication troubleshooting.",
			nil,
			func(domain.ClusterState) int { return 1 },
			evaluateEKS402,
		),
	}
}

func isBadKMSKeyState(keyState string) bool {
	switch keyState {
	case "Disabled", "PendingDeletion", "PendingReplicaDeletion", "Unavailable":
		return true
	default:
		return false
	}
}

func kmsKeyLabel(key domain.CloudKMSKey) string {
	if key.KeyARN != "" {
		return key.KeyARN
	}
	return nonEmptyOr(key.KeyID, "<unknown>")
}

func evaluateEKS301(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil {
		return nil
	}
	var badARNs, badStates []string
	for _, key := range eks.KMSKeys {
		if isBadKMSKeyState(key.KeyState) {
			badARNs = append(badARNs, kmsKeyLabel(key))
			badStates = append(badStates, key.KeyState)
		}
	}
	if len(badARNs) == 0 {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "encryptionConfig.provider.keyArn", Value: joinedSorted(badARNs), Message: "KMS keys used for EKS secrets encryption are in a disabled or pending state"},
		{Field: "kms.keyState", Value: joinedSorted(badStates), Message: "Observed non-active KMS key states"},
	})}
}

func evaluateEKS302(_ context.Context, state domain.ClusterState) []domain.Finding {
	if state.Cloud.Parameters["requireCustomerManagedKey"] != "true" {
		return nil
	}
	eks := eksContext(state)
	if eks == nil {
		return nil
	}
	awsOwned := false
	for _, key := range eks.KMSKeys {
		if key.KeyManager == "AWS" {
			awsOwned = true
			break
		}
	}
	if len(eks.EncryptionKeyARNs) > 0 && !awsOwned {
		return nil
	}
	keyARNs := joinedSorted(eks.EncryptionKeyARNs)
	reason := "Cluster uses AWS-owned KMS key(s) rather than a customer-managed CMK"
	if len(eks.EncryptionKeyARNs) == 0 {
		reason = "Cluster has no customer-managed encryption key configured; default AWS-owned envelope encryption applies"
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "encryptionConfig.encryptionKeyArns", Value: keyARNs, Message: reason},
		{Field: "policy.requireCustomerManagedKey", Value: "true", Message: "Policy parameter requireCustomerManagedKey is enabled"},
	})}
}

func customerSymmetricKeys(state domain.ClusterState) []domain.CloudKMSKey {
	eks := eksContext(state)
	if eks == nil {
		return nil
	}
	var out []domain.CloudKMSKey
	for _, key := range eks.KMSKeys {
		if key.KeyManager != "CUSTOMER" {
			continue
		}
		if key.KeySpec != "" && key.KeySpec != "SYMMETRIC_DEFAULT" {
			continue
		}
		if key.KeyUsage != "" && key.KeyUsage != "ENCRYPT_DECRYPT" {
			continue
		}
		out = append(out, key)
	}
	return out
}

func countCustomerSymmetricKeys(state domain.ClusterState) int {
	return len(customerSymmetricKeys(state))
}

func evaluateEKS303(_ context.Context, state domain.ClusterState) []domain.Finding {
	var unrotated []string
	for _, key := range customerSymmetricKeys(state) {
		if key.RotationEnabled != nil && !*key.RotationEnabled {
			unrotated = append(unrotated, kmsKeyLabel(key))
		}
	}
	if len(unrotated) == 0 {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "kms.customerKeyArns", Value: joinedSorted(unrotated), Message: "Customer-managed symmetric KMS keys with automatic rotation disabled"},
		{Field: "kms.keyRotationEnabled", Value: "false", Message: "Automatic KMS key rotation is disabled"},
	})}
}

func evaluateEKS401(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.Logs["audit"] {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{{
		Field:   "logging.clusterLogging.audit.enabled",
		Value:   "false",
		Message: "EKS control plane audit logging is not enabled",
	}})}
}

func evaluateEKS402(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || !eks.Logs["audit"] {
		return nil
	}
	apiEnabled := eks.Logs["api"]
	authEnabled := eks.Logs["authenticator"]
	if apiEnabled && authEnabled {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "logging.clusterLogging.api.enabled", Value: strconv.FormatBool(apiEnabled), Message: "Indicates whether EKS api control plane logs are enabled"},
		{Field: "logging.clusterLogging.authenticator.enabled", Value: strconv.FormatBool(authEnabled), Message: "Indicates whether EKS authenticator control plane logs are enabled"},
	})}
}
