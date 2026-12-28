# Appendix A — Ready-to-Use IAM Policies, RBAC Manifests, and Terraform Snippets

**Purpose:** Single copy-paste reference for onboarding artifacts shown in the wizard (`11`), emitted by `kubehunt install-rbac` / docs, and referenced in tests. **Never** render secrets into these snippets. Where a customer-specific value is needed, use explicit uppercase `<PLACEHOLDER>` tokens (never realistic-looking fake secrets or `0.0.0.0/0` CIDRs in fix commands).

**Maintenance rule:** Any IAM action or ClusterRole change must be updated simultaneously here, in `02`/`03`, and in wizard template tests. A unit test (`internal/web/cloud_templates_test.go` — planned in PM backlog) parses every embedded JSON policy with `encoding/json` and validates every `K8s` manifest block with `sigs.k8s.io/yaml` (already in go.mod) so broken YAML/JSON can never ship in UI copy buttons.

---

## 1. Kubernetes RBAC (`kubehunt-readonly`)

### 1.1 Cluster-wide read (`ClusterRole`) — default baseline

Verbs `get, list` only on the exact 19 kinds KubeHunt's collector reads (`internal/kube/collectors/cluster.go`), plus no Secret/ConfigMap/proxy permissions (`03`).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kubehunt-readonly
  labels:
    app.kubernetes.io/name: kubehunt
rules:
  - apiGroups: [""]
    resources: ["namespaces", "pods", "services", "serviceaccounts"]
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources: ["jobs", "cronjobs"]
    verbs: ["get", "list"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses", "networkpolicies"]
    verbs: ["get", "list"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]
    verbs: ["get", "list"]
  - apiGroups: ["admissionregistration.k8s.io"]
    resources:
      - "validatingadmissionpolicies"
      - "validatingadmissionpolicybindings"
      - "validatingwebhookconfigurations"
    verbs: ["get", "list"]
```

### 1.2 Namespace-scoped variant (`Role` per namespace — for scoped onboarding)

When customer only allows namespace-scoped reads in `<NAMESPACE>` (creates `Role` + `RoleBinding` in `<NAMESPACE>` instead of `ClusterRoleBinding`):
- Keep `ClusterRole` above applied or define a `Role` with the same rules **except `namespaces` and cluster-scoped resources** (`clusterroles`, `clusterrolebindings`, `validatingwebhookconfigurations`, and cluster-wide `validatingadmissionpolicies` are cluster-scoped — cannot live in a namespaced `Role`!). On a `Role`-only grant:
  - KubeHunt scans with `ScanOptions.Namespaces = ["<NAMESPACE>"]` (and `Cluster` namespace list via `get` on `<NAMESPACE>` only or names list known from config).
  - Cluster-scoped rules (clusterroles, clusterrolebindings, webhook configs) mark `not_assessed` via `state.Gaps` -> `scan_checks` not_assessed -> prior findings not resolved (`05` §7).
  - Exact `Role` YAML generator filters out non-namespaced `Kind` rules (`ClusterRole`/`ClusterRoleBinding`/`Namespace`/`ValidatingWebhookConfiguration` and cluster-scoped VAP — note `ValidatingAdmissionPolicy` and `ValidatingAdmissionPolicyBinding` ARE cluster-scoped too — exclude `validatingadmissionpolicies`, `validatingadmissionpolicybindings`, `validatingwebhookconfigurations` from namespaced `Role` rules!). Unit-test generated namespaced `Role` YAML against a hardcoded forbidden-cluster-scoped-resource deny list in test.

### 1.3 Binding examples per provider

- **Generic Group (used by AWS access entry `kubernetesGroups` or OIDC group):**
  ```yaml
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata:
    name: kubehunt-readonly-readers
    labels:
      app.kubernetes.io/name: kubehunt
  roleRef:
    apiGroup: rbac.authorization.k8s.io
    kind: ClusterRole
    name: kubehunt-readonly
  subjects:
    - kind: Group
      apiGroup: rbac.authorization.k8s.io
      name: kubehunt:readers
  ```
- **GCP Workload Identity / Google group or Google service account email:** K8s `User` subject with SA email (GKE IAM RBAC maps `roles/container.developer` etc. — for custom ClusterRole use `kind: User, name: "<SA_EMAIL>"` — GKE IAM users authenticated via Google accounts or service accounts use email as K8s username on GKE; verify GKE IAM->RBAC subject name behavior — on GKE, IAM principals authorized by K8s RBAC use their Google account email or service account email as `User` name — cite GKE `authenticating-to-gke` docs when embedding).
- **Azure Entra group object ID:** `kind: Group, name: "<ENTRA_GROUP_OBJECT_ID>"` (Entra `groups` claim carries group object IDs — guide users to group object ID rather than group display name which can be renamed or contain spaces; wizard field label `"Microsoft Entra group object ID (GUID)"` with format validation `^[0-9a-fA-F-]{36}$`).

---

## 2. Amazon Web Services (EKS)

### 2.1 IAM read-only policy document (`kubehunt-eks-readonly.json`)

Exact action names cross-checked against AWS EKS CLI v2 operation list (`aws eks help`) and Datadog's verified CSM IAM permission list — includes **no non-existent actions** (removed nonexistent `eks:DescribeAccessPolicies` — access policy metadata comes from `eks:ListAccessPolicies`).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EKSClusterRead",
      "Effect": "Allow",
      "Action": [
        "eks:DescribeCluster",
        "eks:ListNodegroups",
        "eks:DescribeNodegroup",
        "eks:ListAddons",
        "eks:DescribeAddon",
        "eks:ListFargateProfiles",
        "eks:DescribeFargateProfile",
        "eks:ListAccessEntries",
        "eks:DescribeAccessEntry",
        "eks:ListAssociatedAccessPolicies",
        "eks:ListPodIdentityAssociations",
        "eks:DescribePodIdentityAssociation",
        "eks:ListIdentityProviderConfigs",
        "eks:DescribeIdentityProviderConfig",
        "eks:ListInsights",
        "eks:DescribeInsight"
      ],
      "Resource": "arn:aws:eks:*:*:cluster/*"
    },
    {
      "Sid": "EKSAccountCatalogRead",
      "Effect": "Allow",
      "Action": [
        "eks:ListClusters",
        "eks:ListAccessPolicies",
        "eks:DescribeClusterVersions",
        "eks:DescribeAddonVersions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2AndLoadBalancerRead",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeLaunchTemplateVersions",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "KMSMetadataRead",
      "Effect": "Allow",
      "Action": [
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IAMTrustMetadataRead",
      "Effect": "Allow",
      "Action": [
        "iam:GetRole",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:GetOpenIDConnectProvider",
        "iam:ListOpenIDConnectProviders",
        "iam:ListAccountAliases"
      ],
      "Resource": "*"
    }
  ]
}
```

Optional add-on statements (presented as toggles in wizard Step 5 "Scope & optional enrichments", never silently included):
- **ECR registry hygiene checks (Phase 2):**
  ```json
  {
    "Sid": "ECRRegistryPostureRead",
    "Effect": "Allow",
    "Action": [
      "ecr:DescribeImages",
      "ecr:DescribeRepositories",
      "ecr:DescribeRegistry",
      "ecr:GetRegistryPolicy",
      "ecr:GetRegistryScanningConfiguration",
      "ecr:GetLifecyclePolicy",
      "ecr:GetRepositoryPolicy"
    ],
    "Resource": "*"
  }
  ```
  (`ecr:DescribeRegistry` / `GetRegistryPolicy` / `GetRegistryScanningConfiguration` are registry-scoped — `Resource: "*"` required.)
- **Headless ECR image layer pulling (optional Phase 2 `--images` on server):**
  ```json
  {
    "Sid": "ECRImagePullRead",
    "Effect": "Allow",
    "Action": [
      "ecr:GetAuthorizationToken",
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer"
    ],
    "Resource": "*"
  }
  ```
  (`ecr:GetAuthorizationToken` requires `Resource: "*"`. Keep this statement OFF by default so scanner role never has image-layer pull unless admin explicitly turns on container image scanning — least privilege + zero unnecessary bandwidth.)
- **Optional AWS Security Hub & GuardDuty import (Phase 2 external evidence pull):**
  - `securityhub:GetFindings` (Resource `*` — IAM supports resource-level on `securityhub:Resource/...`? Security Hub GetFindings resource-level support limited — use `Resource: "*"` and document; also `securityhub:DescribeStandards`, `securityhub:GetSecurityHubSubscription`? Only add `GetFindings` + `DescribeStandards` verified in SAR — verify exact `securityhub:DescribeStandards` action name in Service Authorization Reference before embedding).
  - `guardduty:ListDetectors`, `guardduty:ListFindings`, `guardduty:GetFindings` (scope to detector ARNs after `ListDetectors`, `GetFindings` on detector ARN).
  - **If `ListAccessEntries` / `ListAssociatedAccessPolicies` needs broader Resource ARN than `cluster/*`:** `ListAssociatedAccessPolicies` API accepts `--cluster-name` + `--principal-arn` (operates on association resources) — AWS IAM supports `cluster` resource for EKS association APIs, but if live preflight reports `AccessDenied` on `Resource: cluster/*` due to association ARN scope, split `ListAssociatedAccessPolicies` into its own statement with `Resource: "*"` and note in code comment why (`resource-level permissions not enforced on this association action — read-only List action only`). Preflight detects this live instead of shipping broken policy.

### 2.2 IAM role trust policy for cross-account `AssumeRole` (customer's target account role)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KubeHuntHubAssumeRole",
      "Effect": "Allow",
      "Principal": {
        "AWS": "<HUB_PRINCIPAL_ARN>"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<EXTERNAL_ID>"
        }
      }
    }
  ]
}
```
`<HUB_PRINCIPAL_ARN>` is either KubeHunt EC2 instance role ARN (`arn:aws:iam::<HUB_ACCT>:role/<hub-role>` — when role is assumed via instance profile, use the **IAM Role ARN** not instance profile ARN; role session trust principal for IAM role is role ARN which AWS resolves to assumed-role? For `sts:AssumeRole` from EC2 instance role, Principal `"AWS": "arn:aws:iam::<acct>:role/<role-name>"` works cleanly in trust policy (STS maps role session to role principal — AWS IAM docs recommend specifying role ARN rather than instance profile ARN which mutates on instance profile recreate). Include note explaining role ARN vs user ARN.)

### 2.3 EKS access entry CLI commands (for IAM role -> K8s `kubehunt:readers` Group)

Preferred path (`authenticationMode` includes `API` — default for new EKS clusters with access entries):

```bash
# 1. Apply ClusterRole and ClusterRoleBinding (grants Group kubehunt:readers) from section 1.
kubectl apply -f kubehunt-rbac.yaml

# 2. Create a STANDARD access entry for the scanner IAM Role with Kubernetes group mapping.
# Region must match the EKS cluster's region.
aws eks create-access-entry \
  --region <AWS_REGION> \
  --cluster-name <CLUSTER_NAME> \
  --principal-arn <SCANNER_IAM_ROLE_ARN> \
  --type STANDARD \
  --kubernetes-groups kubehunt:readers

# 3. Verify entry and Kubernetes groups.
aws eks describe-access-entry \
  --region <AWS_REGION> \
  --cluster-name <CLUSTER_NAME> \
  --principal-arn <SCANNER_IAM_ROLE_ARN>
```

Notes:
- If cluster uses `CONFIG_MAP` only (`accessConfig.authenticationMode == "CONFIG_MAP"` — `create-access-entry` rejected on legacy clusters where access entries not enabled), give legacy `aws-auth` `mapRoles` edit command? KubeHunt never edits `aws-auth` automatically; provide snippet for admin to merge via `eksctl create iamidentitymapping --cluster <CLUSTER> --arn <SCANNER_IAM_ROLE_ARN> --group kubehunt:readers --region <AWS_REGION>` (`eksctl create iamidentitymapping` edits `aws-auth` safely using eksctl's map merge — verified `eksctl` standard command; mark as `eksctl` option and warn requires `eksctl` CLI installed by admin locally). Recommend migrating cluster to `API` or `API_AND_CONFIG_MAP` in docs link.
- Access entry propagation on EKS is immediate; K8s RBAC ClusterRoleBinding is effective within seconds.

### 2.4 Terraform module snippet (`hashicorp/aws` >= 5.x)

Resource types `aws_iam_role`, `aws_iam_role_policy`, `aws_eks_access_entry` are standard real `aws` provider resources (`aws_eks_access_entry` arguments: `cluster_name`, `principal_arn`, `type` default `"STANDARD"`, `kubernetes_groups` list of strings — verified real resource schema in `hashicorp/aws` provider docs).

```hcl
variable "cluster_name" { type = string }
variable "principal_role_arn" {
  type        = string
  description = "IAM Role ARN that KubeHunt uses (the hub's assumed role in this account)."
}
variable "external_id" {
  type        = string
  sensitive   = true
  description = "ExternalId expected by the scanner IAM role trust policy (if role created by this module)."
}

data "aws_partition" "current" {}

# Option A: Reference an existing role created in target account (recommended for cross-account hubs):
# Policy JSON above attached as inline policy on that role.
resource "aws_iam_policy" "kubehunt_readonly" {
  name        = "kubehunt-eks-readonly"
  description = "Read-only AWS API policy for KubeHunt EKS posture scanning"
  policy      = file("${path.module}/kubehunt-eks-readonly.json")
}

resource "aws_iam_role_policy_attachment" "attach" {
  role       = element(split("/", var.principal_role_arn), length(split("/", var.principal_role_arn)) - 1)
  policy_arn = aws_iam_policy.kubehunt_readonly.arn
}

# Applies ClusterRole + ClusterRoleBinding via local kubectl manifest first (admin step or kubernetes provider).
resource "aws_eks_access_entry" "kubehunt" {
  cluster_name      = var.cluster_name
  principal_arn     = var.principal_role_arn
  type              = "STANDARD"
  kubernetes_groups = ["kubehunt:readers"]
}
```
Note on `role` name extraction in HCL: use `split("/", var.principal_role_arn)[length(split("/", var.principal_role_arn)) - 1]` (or `data "aws_iam_role" "scanner" { name = ... }` with explicit `role_name` variable — cleaner: define `variable "role_name" { type = string }` and use `role = var.role_name` directly avoiding ARN split edge cases on paths containing `/` — IAM role names never contain `/` only paths do, last segment is role name so split works, but explicit `role_name` variable is simpler and less error-prone). Use explicit `variable "role_name" { type = string }` in shipped module.

---

## 3. Google Cloud (GKE)

### 3.1 Custom IAM role `kubehuntClusterViewer` (permissions only needed for K8s scanning)

```yaml
title: "KubeHunt GKE Viewer"
description: "Read GKE cluster metadata and connect to GKE API endpoints with cloud OAuth tokens (for KubeHunt scanning)."
stage: "GA"
includedPermissions:
  - container.clusters.get
  - container.clusters.list
  - container.clusters.connect
```
Terraform (`google` provider): `google_project_iam_custom_role` with `project`, `role_id = "kubehuntClusterViewer"`, `title`, `description`, `permissions = ["container.clusters.get", "container.clusters.list", "container.clusters.connect"]` (note `google_project_iam_custom_role` `permissions` argument list strings, `stage = "GA"`). Grant binding `google_project_iam_member` with `role = google_project_iam_custom_role.viewer.id` (format `projects/<proj>/roles/kubehuntClusterViewer` — `.id` on `google_project_iam_custom_role` returns `projects/{{project}}/roles/{{role_id}}` — verify format `.name` vs `.id` in provider docs at implementation — `.name` or constructed `"projects/${var.project_id}/roles/${google_project_iam_custom_role.viewer.role_id}"` is unambiguous: build string explicitly `projects/${var.project_id}/roles/kubehuntClusterViewer` — deterministic and provider-version-safe!).

### 3.2 Workload Identity Federation for an external KubeHunt hub (keyless — recommended cross-cloud setup)

Scenario: KubeHunt hub runs on AWS EC2 (instance IAM role) or on-prem OIDC; hub federates into GCP to impersonate a GCP service account `kubehunt-gke@<PROJECT>.iam.gserviceaccount.com` without storing GCP SA JSON keys.

Example OIDC issuer (works for any OIDC issuer hub exposes — e.g., AWS IAM OIDC or a self-managed OIDC issuer; for AWS-native EC2 workloads simpler alternative: `sts:AssumeRole` on AWS + AWS IAM role principal mapped directly in GCP WIF `aws` provider — GCP WIF supports **`type = "aws"` provider** trusting an AWS account principal directly without OIDC token server! GCP Workload Identity Federation `type = "aws"` uses AWS STS `GetCallerIdentity` signed URL token exchange via `external_account` (`token_url` + AWS STS regional endpoint) — Google officially supports AWS-based WIF `credential_source: {type: "aws", environment_id: "aws1", regional_cred_verification_url: ...}` which `oauth2/google` Go library supports natively (`external_account` with `aws` credential source!). Recommend **`aws` WIF provider** when KubeHunt runs on AWS EC2 and hub identity is AWS IAM role (zero OIDC server needed — pure AWS IAM identity -> GCP SA impersonation!):
- `google_iam_workload_identity_pool` (`workload_identity_pool_id = "kubehunt-pool"`, `project`).
- `google_iam_workload_identity_pool_provider` with **`aws` provider block**: `provider_id = "aws-provider"`, `aws { account_id = "<AWS_ACCOUNT_ID>" }` (in `google` provider Terraform `aws {}` block inside `google_iam_workload_identity_pool_provider` — real field `aws { account_id }` — verify attribute name `aws` block `account_id` in provider docs at build; attribute condition on AWS role ARN `attribute.aws_role == 'arn:aws:iam::<ACCT>:role/<ROLE>'` so ONLY KubeHunt's specific role can assume this SA, not any role in AWS account!). Always include **`attribute_condition`** restricting to exact role ARN / exact SA subject — never leave pool provider condition empty allowing all principals in AWS account to impersonate!
- SA impersonation grant on the GCP service account to the pool principalSet:
  `member = "principalSet://iam.googleapis.com/projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/kubehunt-pool/attribute.aws_role/arn:aws:iam::<AWS_ACCOUNT_ID>:role/<HUB_ROLE_NAME>"` — principalSet string format from WIF docs (verify exact URL-encoding of attribute value in principalSet strings — principalSet paths containing `:` and `/` in attribute value often URL-encoded or kept raw — Google's official AWS WIF docs give exact principalSet format; instruct wizard to generate principalSet via Google documented template and unit-test against official example strings — don't eyeball URL encoding!). Simpler principalSet alternative supported by GCP: pool-wide principalSet `"principalSet://iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/kubehunt-pool/*"` with `attribute_condition` on provider restricting to exact AWS role ARN — pool-level member binding + provider attribute_condition gives exact scoping and avoids URL-encoding nested ARN slashes! Document this safe pattern: narrow `attribute_condition` on provider (exact `attribute.aws_role` equality) + pool-scoped principalSet member binding `.../workloadIdentityPools/<POOL_ID>/*` (principalSet suffix `*` standard GCP WIF syntax) or `attribute.service_account` mapping — verify exact wildcard principalSet syntax against `https://cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds` when implementing snippet test, and provide manual gcloud command alternative with explicit `principalSet://...` example from official doc.
- IAM roles on the SA: `roles/iam.serviceAccountTokenCreator` granted on the SA itself (`google_service_account_iam_member` resource: `service_account_id = google_service_account.kubehunt.name`, `role = "roles/iam.serviceAccountTokenCreator"`, `member = <pool principalSet>`).

### 3.3 GKE Workload Identity for an in-cluster KubeHunt hub (Phase 3 relay on GKE)

- SA annotation: `iam.gke.io/gcp-service-account: kubehunt-gke@<PROJECT>.iam.gserviceaccount.com` on K8s SA in `kubehunt-system` namespace.
- GCP binding: `roles/iam.workloadIdentityUser` on the GSA granted to K8s SA principal `serviceAccount:<PROJECT>.svc.id.goog[<NAMESPACE>/<KSA_NAME>]` (`member = "serviceAccount:${var.project_id}.svc.id.goog[${var.ksa_namespace}/${var.ksa_name}]"` — classic documented format `serviceAccount:<project>.svc.id.goog[ns/ksa]` verified in GKE WI docs — stable format used for years).
- Pod binding check from K8s API: annotation `iam.gke.io/gcp-service-account` on SA (already in K08) + node pool `workloadMetadataConfig.mode == "GKE_METADATA"` (`04` `KSCAN-GKE-201`).

### 3.4 GKE IAM custom role permission boundary note
`roles/container.clusterViewer` includes `container.clusters.get` and `container.clusters.connect`; our custom role explicitly lists `container.clusters.list` too so `gcloud container clusters list` / `ListClusters` discovery works even if predefined role granularity varies by release. We never include `container.clusters.update`, `delete`, `create`, or `container.clusters.getCredentials` (legacy cert retrieval).

---

## 4. Microsoft Azure (AKS)

### 4.1 Custom Azure role definition JSON (management actions + Kubernetes dataActions)

Create with `az role definition create --role-definition kubehunt-azure-role.json`:

```json
{
  "Name": "KubeHunt AKS Reader",
  "Description": "Read AKS cluster configuration, fetch user kubeconfig credentials, and read cluster/diagnostic settings plus required Kubernetes read-only objects for KubeHunt scanning.",
  "IsCustom": true,
  "Actions": [
    "Microsoft.ContainerService/managedClusters/read",
    "Microsoft.ContainerService/managedClusters/listClusterUserCredential/action",
    "Microsoft.Insights/diagnosticSettings/read",
    "Microsoft.Security/pricings/read"
  ],
  "NotActions": [
    "Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action"
  ],
  "DataActions": [
    "Microsoft.ContainerService/managedClusters/pods/read",
    "Microsoft.ContainerService/managedClusters/services/read",
    "Microsoft.ContainerService/managedClusters/serviceaccounts/read",
    "Microsoft.ContainerService/managedClusters/namespaces/read",
    "Microsoft.ContainerService/managedClusters/apps/deployments/read",
    "Microsoft.ContainerService/managedClusters/apps/statefulsets/read",
    "Microsoft.ContainerService/managedClusters/apps/daemonsets/read",
    "Microsoft.ContainerService/managedClusters/apps/replicasets/read",
    "Microsoft.ContainerService/managedClusters/batch/jobs/read",
    "Microsoft.ContainerService/managedClusters/batch/cronjobs/read",
    "Microsoft.ContainerService/managedClusters/networking.k8s.io/ingresses/read",
    "Microsoft.ContainerService/managedClusters/networking.k8s.io/networkpolicies/read",
    "Microsoft.ContainerService/managedClusters/rbac.authorization.k8s.io/roles/read",
    "Microsoft.ContainerService/managedClusters/rbac.authorization.k8s.io/rolebindings/read",
    "Microsoft.ContainerService/managedClusters/rbac.authorization.k8s.io/clusterroles/read",
    "Microsoft.ContainerService/managedClusters/rbac.authorization.k8s.io/clusterrolebindings/read",
    "Microsoft.ContainerService/managedClusters/admissionregistration.k8s.io/validatingadmissionpolicies/read",
    "Microsoft.ContainerService/managedClusters/admissionregistration.k8s.io/validatingadmissionpolicybindings/read",
    "Microsoft.ContainerService/managedClusters/admissionregistration.k8s.io/validatingwebhookconfigurations/read"
  ],
  "NotDataActions": [],
  "AssignableScopes": [
    "/subscriptions/<SUBSCRIPTION_ID>"
  ]
}
```

**Important verification caveats to put directly under wizard copy block and in code:**
- `NotDataActions: []` and `NotActions` explicitly deny nothing KubeHunt needs (listing `listClusterAdminCredential/action` in `NotActions` is belt-and-suspenders: `Actions` wildcard is not used anyway, explicit `NotActions` documents intent — valid Azure role schema supports `NotActions`).
- **`DataActions` group/resource path format:** doc example verified `Microsoft.ContainerService/managedClusters/apps/deployments/read` (`<api-group>/<plural-resource>/read` — e.g. `apps/deployments/read` from official example; `networking.k8s.io/...` and `rbac.authorization.k8s.io/...` follow same pattern — check full `Microsoft.ContainerService` resource provider operation list via `az provider operation show --namespace Microsoft.ContainerService` at onboarding preflight! **Azure validates custom role `dataActions` on creation: if a dataAction string doesn't exist in `Microsoft.ContainerService` provider operations, `az role definition create` fails with `InvalidDataAction` / role definition validation error.** So wizard step 3 offers a **preflight "Validate custom role operations" check** that queries `https://management.azure.com/providers/Microsoft.ContainerService?api-version=2024-07-01` or `Microsoft.Authorization` provider operations to filter or confirm exact dataAction strings against live `Microsoft.ContainerService` operations list before user runs command — never have user paste a JSON that fails Azure validation!). Core group path for `pods`/`namespaces` (`v1` vs `""`) — verify via `Microsoft.ContainerService` operations list: if core group path is `Microsoft.ContainerService/managedClusters/pods/read` or `.../v1/pods/read` — live provider operations query gives ground truth! Make that an explicit preflight API call (`GET .../subscriptions/{sub}/providers/Microsoft.ContainerService?api-version=...` or `GET https://management.azure.com/providers/Microsoft.ContainerService/operations?api-version=...` — operations endpoint is tenant-level non-subscription or subscription-scoped — use documented Azure operations endpoint `GET /providers/Microsoft.ContainerService/operations?api-version=2024-...` which requires only `Microsoft.Authorization/...` or authenticated ARM token — build role `dataActions` dynamically from returned `operations[].name` filtering read paths for KubeHunt's resource list! **Best engineering solution: construct `dataActions` dynamically from the live `Microsoft.ContainerService/operations` catalog**, selecting entries ending in `/read` whose resource name matches the 19 kinds — guarantees valid strings and correct core-group spelling!). Document that algorithm in wizard generation code and put static JSON above as illustrative template pending live operation filter.
- Role assignments take up to **5 minutes** (Entra webhook) to propagate (and up to 10 min in some Azure services) — preflight retries 403 with friendly message (`02` §4.2).
- Cluster must use **Microsoft Entra ID authorization (`aadProfile.enableAzureRbac == true`)** for `dataActions` to be consulted by K8s authorization webhook! If cluster uses **Kubernetes native RBAC** (`enableAzureRbac == false`), `dataActions` have no effect on kube-apiserver authorization — customer must apply `kubehunt-readonly` ClusterRole + ClusterRoleBinding bound to Entra group/user (`kind: Group, name: "<ENTRA_GROUP_OBJECT_ID>"`). Wizard checks `aadProfile.enableAzureRbac` via ARM and shows the right instructions automatically (never tells user only to assign custom Azure RBAC role on a non-Azure-RBAC AKS cluster — would produce 403 everywhere!). This is an essential correctness gate.

### 4.2 Azure CLI onboarding commands (role assignment + kubelogin credentials)

For Entra ID authorization enabled AKS (`enableAzureRbac: true`):
```bash
SUBSCRIPTION_ID="<SUBSCRIPTION_ID>"
RG="<RESOURCE_GROUP>"
CLUSTER="<AKS_CLUSTER_NAME>"
PRINCIPAL_OBJECT_ID="<ENTRA_GROUP_OR_SP_OBJECT_ID>"   # use --assignee-object-id to skip Graph lookup permission requirements

az account set --subscription "$SUBSCRIPTION_ID"

# Assign ARM read permissions role definition at cluster resource scope:
AKS_ID=$(az aks show --name "$CLUSTER" --resource-group "$RG" --query id --output tsv)
az role assignment create \
  --assignee-object-id "$PRINCIPAL_OBJECT_ID" \
  --assignee-principal-type ServicePrincipal \
  --role "<ROLE_DEFINITION_NAME_OR_ID>" \
  --scope "$AKS_ID"
```
Using `--assignee-object-id` with `--assignee-principal-type` avoids requiring Microsoft Graph `Directory.Read.All` permission on caller just to resolve UPN (`az role assignment create --assignee <upn>` calls Microsoft Graph to look up object ID — `--assignee-object-id` skips Graph lookup! Great practical tip — KubeHunt UI recommends entering object ID and shows `--assignee-object-id` command).
Note `--assignee-principal-type` accepts `User`/`Group`/`ServicePrincipal`/`ForeignGroup` (for Managed Identity use `ServicePrincipal` — managed identities in Entra are ServicePrincipal objects — correct).

### 4.3 Azure Managed Identity / Entra Workload Identity on AKS for hub running on AKS (Phase 3 relay or hub on AKS)

- Hub on AKS using Entra Workload Identity for ARM calls (`azidentity.NewWorkloadIdentityCredential` — `02` §4.1):
  1. Hub K8s ServiceAccount annotated `azure.workload.identity/client-id: "<MANAGED_IDENTITY_CLIENT_ID>"` and **hub pod template label `azure.workload.identity/use: "true"`** (same label rule we test on customer pods in `KSCAN-K08-005` — eat our own dogfood: KubeHunt's own hub Helm manifest must include label `azure.workload.identity/use: "true"` on its pod template!).
  2. Azure User-Assigned Managed Identity has **Federated Identity Credential** (`subject = system:serviceaccount:kubehunt-system:kubehunt-hub`, `audiences = ["api://AzureADTokenExchange"]`, `issuer = AKS OIDC issuer URL`) and Azure role assignments (`Reader` on subscriptions for discovery or custom role above on specific clusters/subscriptions; custom role `KubeHunt AKS Reader` on management scope).
- `azidentity` environment variables in hub pod (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_FEDERATED_TOKEN_FILE` — Microsoft webhook injects all three automatically onto labeled pods when Workload Identity enabled on cluster!). Using `DefaultAzureCredential` or explicit `NewWorkloadIdentityCredential` reading those env vars requires zero static secrets.

---

## 5. Preflight & verification commands (copyable reference for admins — NOT executed by KubeHunt)

KubeHunt's server preflight runs in-process `GET` probes (`03` §1.5 — never `SelfSubjectAccessReview` because POST is blocked by `readOnlyTransport`). For admins who want to verify with `kubectl` from their own terminal, wizard shows copyable reference commands:

```bash
# 1. Identity / basic API reachability & K8s version
kubectl --context <CONTEXT> version

# 2. Read-only checks (never touch write verbs — mirrors kubehunt probes)
kubectl --context <CONTEXT> get namespaces --limit=5
kubectl --context <CONTEXT> get pods --all-namespaces --limit=5
kubectl --context <CONTEXT> get deployments --all-namespaces --limit=5
kubectl --context <CONTEXT> get clusterroles --limit=5
kubectl --context <CONTEXT> get rolebindings --all-namespaces --limit=5
kubectl --context <CONTEXT> get clusterrolebindings --limit=5
kubectl --context <CONTEXT> get networkpolicies --all-namespaces --limit=5
kubectl --context <CONTEXT> get validatingadmissionpolicies --limit=5

# Reference `auth can-i` checks (admin terminal — KubeHunt server itself uses GET probes due to read-only policy):
kubectl --context <CONTEXT> auth can-i list roles.rbac.authorization.k8s.io
kubectl --context <CONTEXT> auth can-i list secrets   # Expected: "no" — KubeHunt never needs Secrets!
```
Notice the **positive signal** UX: if `kubectl auth can-i list secrets` returns `"yes"` for the scanner identity, KubeHunt preflight displays an amber `"Over-privileged scanner"` warning (scanner identity can read Secrets although KubeHunt never requests them — recommend tightening role). A security scanner that warns when you over-privilege it is a memorable trust builder — include as Phase 1 preflight feature (probing `GET /api/v1/namespaces/default/secrets?limit=0`? Never GET Secrets even `limit=0` — do not probe secrets endpoints at all! Instead only show the `kubectl auth can-i list secrets` command in copyable admin reference text for manual verification — keep KubeHunt's own HTTP client from ever touching `/secrets` path at all. State explicitly: **KubeHunt's automated preflight never sends any request to a `/secrets` URL path, even `limit=0` — only manual `kubectl` reference text shows the secrets check command.** That's clean and preserves zero-secret-touch guarantee verifiable in proxy logs.)

---

## 6. Verification tests for template correctness

- `TestCloudRoleTemplatesAreValidJSON` — parses all embedded IAM/role JSON snippets (Azure role JSON with `<SUBSCRIPTION_ID>` placeholder replaced by a real-format GUID before strict JSON schema check; IAM policies tested with standard IAM policy JSON schema fields: `Version`, `Statement` array, `Effect` in `Allow`/`Deny`, `Action` non-empty, no duplicate `Sid` in policy, no `"Action": "*"` anywhere in scanner policies!).
- `TestKubernetesClusterRoleMatchesInventoryKinds` — parses `kubehunt-readonly` YAML via `k8s.io/api/rbac/v1` `ClusterRole` (or `sigs.k8s.io/yaml` into `rbacv1.ClusterRole` — `k8s.io/api` already in go.mod) and asserts:
  - Every verb in `get, list` (set equality — no `watch`, `create`, `patch`, `update`, `delete`, `impersonate`).
  - Union of rules covers the exact 19 `domain.InventoryKinds` resources with their correct `apiGroups` (mapping table derived from `collectors/cluster.go` verified list — test fails if someone later adds a 20th collected kind in collector without updating ClusterRole manifest! Also skip rules for optional kinds not yet collected).
  - Asserts `secrets`, `configmaps`, `pods/exec`, `nodes/proxy` **never** appear in `resources` strings.
- `TestEKSAccessEntryCLICommandsWellFormed` — asserts commands reference `--type STANDARD` and never `AmazonEKSAdminViewPolicy` or `AmazonEKSClusterAdminPolicy`.
- `TestAzureRoleDataActionsFilteredFromProviderCatalog` — unit-test role generator with a recorded sample `Microsoft.ContainerService/operations` JSON fixture so generated `dataActions` only use strings present in catalog, missing kinds reported explicitly to wizard instead of silently omitted from role.
