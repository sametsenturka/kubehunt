# 02 — Cloud Authentication, IAM, and Cluster Discovery Standard

**Normative scope:** How KubeHunt authenticates to AWS, Google Cloud, and Azure; the minimum IAM permissions required for scanning; how Kubernetes API tokens are minted and refreshed in-process; how clusters and node pools are discovered across regions/locations/subscriptions; and how clusters are uniquely identified.

**Research verification date:** 2026-12-28. All API field names and enum values below were checked against official REST/IAM documentation (links at the end of each provider section). Where a vendor field is deprecated, this file marks it explicitly so implementers do not build on dead fields.

---

## 1. Go SDK & dependency standards

`go.mod` on `b010c15` has **no** AWS, Azure, or Google Cloud service SDKs. It uses pure-Go SQLite (`modernc.org/sqlite`) and cross-compiles static binaries for Linux, macOS, and Windows (`scripts/build-release.sh`).

### 1.1 Approved packages (modular, pure Go, `CGO_ENABLED=0` safe)

| Cloud | Module(s) to add | Purpose |
| --- | --- | --- |
| AWS | `github.com/aws/aws-sdk-go-v2` (core `aws`, `config`, `credentials`), `service/sts`, `service/eks`, `service/ec2`, `service/kms`, `service/elasticloadbalancingv2`, `service/iam` (Phase 2: `service/securityhub`, `service/organizations`) | Use **SDK v2 modular service clients**, one package per service. Go's linker only includes imported packages. Never import monolithic AWS SDK v1 (`aws-sdk-go` full) or `service/cloudfront`-style unused clients. |
| Google Cloud | `golang.org/x/oauth2/google`, `google.golang.org/api/container/v1` (`container/v1`), `google.golang.org/api/cloudresourcemanager/v3` (discovery of projects if granted), `google.golang.org/api/securitycenter/v2` (optional SCC import), `google.golang.org/api/iamcredentials/v1` (SA impersonation) | Modular REST packages. Use `google.golang.org/grpc` only if already required by transitive deps — prefer JSON/REST `google.golang.org/api/...` over adding full gRPC API client stacks when not needed. |
| Azure | `github.com/Azure/azure-sdk-for-go/sdk/azidentity`, `sdk/azcore`, `sdk/resourcemanager/containerservice/armcontainerservice/v8` (pin a current stable major available at build time — verify latest major on pkg.go.dev at implementation time, never guess version in go.mod without `go mod tidy` verification), `sdk/resourcemanager/security/armsecurity/v3` (optional Defender pricing/assessments import), `sdk/resourcemanager/monitor/armmonitor` (optional diagnostic settings list — note: `managedClusters` diagnostic settings live under `Microsoft.Insights/diagnosticSettings` extension resource on the cluster resource ID, or Azure Resource Graph). | Use **modern modular `sdk/resourcemanager/...`** packages only. Never legacy `github.com/Azure/azure-sdk-for-go/services/...` monoliths or `github.com/Azure/go-autorest` hand-rolled auth chains. |
| Rate limiting | `golang.org/x/time/rate` — **already in `go.mod`** (`v0.15.0`, indirect) | Promote to direct dependency; token bucket limiters per cloud account/region. |

### 1.2 Dependency hygiene rules

- Run `CGO_ENABLED=0 go build ./cmd/kubehunt` and the full release matrix (linux/darwin/windows, amd64/arm64) in CI to prove zero CGO requirements sneak in (e.g., avoid Azure Web Account Manager broker login `azidentity` extensions that require CGO or platform GUI; construct explicit credential chains without interactive browser credentials on headless servers).
- Measure binary size delta in release CI: current `b010c15` binary on EC2 is ~98.8 MB. Budget: **< +45 MB** uncompressed increase from cloud SDKs combined. If exceeded, switch to direct HTTPS REST calls + standard signing (AWS SigV4 via SDK's `aws/signer/v4` or hand-written SigV4 — pure stdlib HMAC-SHA256; Google OAuth2 bearer via `oauth2`; Azure Entra token bearer via `azcore` `TokenCredential`) before adding heavy sub-clients.
- **Timeout discipline:** every cloud SDK client config must have explicit HTTP client timeout (default `20s` per request, `Retryer` with max 3 attempts and exponential backoff with jitter respecting `Retry-After` / `x-amz-retry-after` headers) and context deadlines from the scan's cloud collection budget (default `90s` total cloud context collection per cluster, configurable via `cloudTimeout` in config).

---

## 2. AWS (Amazon EKS & self-managed on EC2)

### 2.1 Credential chain & cross-account model

In-process credential resolution order (never shell out to `aws` CLI):

1. **On AWS infrastructure (EC2, ECS, EKS):** default chain — IAM instance profile on EC2 IMDS, ECS task role, EKS Pod Identity / IRSA for a KubeHunt pod on EKS. Use `config.LoadDefaultConfig(ctx, config.WithRegion(region))`.
2. **Cross-account scan role (`sts:AssumeRole`):** hub role in KubeHunt's account assumes a customer-provisioned read-only role in the target account (`RoleArn`), with mandatory `ExternalId` when role belongs to another customer/trust domain. Config fields: `roleArn` (required for cross-account), `externalIdSecret` (reference `env:` or `file:` — external IDs can be sensitive/confused-deputy guards, do not log), `roleSessionName` (default `kubehunt-scan-<8 hex chars>`, never contains tenant secrets or PII), `sessionDuration` (default 3600s, bounded by role's max session duration 3600–43200s).
3. **Named profile (`profile:` in config):** for CLI single-user runs only (`~/.aws/credentials` / `config`). Disallowed in multi-user hosted console mode so users cannot read another admin's local AWS profile — enforce this by policy flag `allowLocalProfiles` (default false for `serve` when `--auth` is enabled).
4. **Static access key ID / secret access key:** supported only via references (`accessKeyID` literal is fine — it is a public identifier, `secretAccessKey: "env:AWS_SECRET_ACCESS_KEY"` or `"file:..."` reference). Discourage in UI with a "Static keys — prefer IAM role" warning badge. Never log `accessKeyID` together with session token; never store secret key in plaintext in SQLite (`03`).

**Partitions:** build ARNs using resolved partition from region or configured `partition` (`aws` default, `aws-us-gov`, `aws-cn`). Use `aws` partition STS/EC2/EKS regional endpoints; for GovCloud/China set explicit regional endpoints. Phase 1 supports commercial `aws` partition fully; GovCloud/China flagged `Beta` until tested.

### 2.2 EKS token minting in-process (no `aws` subprocess)

AWS EKS authenticates IAM principals via `aws-iam-authenticator` on the control plane. The bearer token is a local STS `GetCallerIdentity` presigned URL encoded as:

```
token = "k8s-aws-v1." + base64.RawURLEncoding.EncodeToString([]byte(presignedURL))
```

Requirements for our Go implementation:

- Use AWS SDK for Go v2 `sts.NewPresignClient(stsClient)` or `sts.Client` `GetCallerIdentity` with `smithy-go` presigning (set `PresignExpires: 60 * time.Second` — or default 15m? **Use `X-Amz-Expires=60`** — AWS CLI `get-token` sets presign `Expires` to 60s and token TTL 15m, and `sts` `GetCallerIdentity` has no IAM permission requirement).
- **Must sign and include the header `x-amz-eks-cluster-name: <clusterName>`** on the presigned STS request. `aws-iam-authenticator` on EKS requires this header for cluster scoping. With SDK v2 presign, pass middleware adding `request.Header.Add("x-amz-eks-cluster-name", clusterName)` before signing (verify middleware order puts header injection *before* signing so the signature covers the header — unit-test by decoding base64url URL and asserting signature validates / header present in signed headers).
- Wrap as `k8s-aws-v1.<RawURLEncoding without padding>` — note `base64.RawURLEncoding` (no trailing `=`, uses `-` and `_`).
- **Token TTL = 15 minutes** (EKS caches STS validation; the presigned URL's `X-Amz-Expires=60` governs initial STS validation window only). Cache in `refreshingTokenSource` (`01` §3.2) with `expiry = now + 15m` and refresh margin `2m` (so a new token is minted after 13 minutes, or on 401).
- **NTP/clock skew:** SigV4 requires client clock within ~5 minutes of AWS. On STS `SignatureDoesNotMatch` / `RequestExpired` errors, return a specific error message mentioning NTP clock sync; never print the presigned URL (it is a replayable bearer credential).

### 2.3 Kubernetes authorization on EKS (access entries vs `aws-auth`)

From official EKS docs (`grant-k8s-access`, `access-policy-permissions`):

- Cluster `accessConfig.authenticationMode` values:
  - `CONFIG_MAP` — legacy `aws-auth` ConfigMap only (pre-existing clusters). Once access entries are enabled it cannot be disabled; `API` cannot switch back to `CONFIG_MAP`.
  - `API_AND_CONFIG_MAP` — both `aws-auth` and EKS API access entries.
  - `API` — access entries only (`aws-auth` never consulted for identity). **EKS Auto Mode requires `API` or `API_AND_CONFIG_MAP`** (specifically AWS Auto Mode requires Access entries).
- How KubeHunt's IAM role gets K8s permissions:
  - Option A — Access entry + custom Kubernetes RBAC group (recommended for full K02 RBAC visibility):
    1. Customer applies `kubehunt-readonly` `ClusterRole` + `ClusterRoleBinding` to Group `kubehunt:readers` (YAML in `03`).
    2. Create access entry for the IAM role principal with `type = STANDARD` and `kubernetesGroups: ["kubehunt:readers"]` via `aws eks create-access-entry --cluster-name NAME --principal-arn ROLE_ARN --type STANDARD --kubernetes-groups kubehunt:readers`.
  - Option B — AWS-managed access policy shortcut (simpler onboarding, with documented tradeoff):
    - `arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy` grants `get,list,watch` on most workloads, namespaces, services, network policies, admission? (See official table — **does NOT include `rbac.authorization.k8s.io` `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings`, and does NOT include `secrets`**.) Therefore KubeHunt running with **only `AmazonEKSViewPolicy`** will have **partial coverage on K02 (RBAC analysis)** — preflight must detect `can-i list roles` / probe GET `clusterroles?limit=1` returning 403 and display `"K02 RBAC analysis will be partial: AmazonEKSViewPolicy does not include Kubernetes Roles/RoleBindings. Use the kubehunt-readonly ClusterRole instead."`
    - `arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy` grants `get,list,watch` on `*` — **includes Secret contents and also ConfigMaps**. Since KubeHunt's `readOnlyTransport` only blocks subresource paths (not `GET /api/v1/namespaces/x/secrets`), even though KubeHunt's collector never calls `Secrets().List`, `AmazonEKSAdminViewPolicy` grants excessive privilege on paper. **Standard: never recommend `AmazonEKSAdminViewPolicy` in onboarding templates.** Always recommend Option A (custom least-privilege ClusterRole + `kubehunt:readers` group access entry) or custom RBAC via `aws-auth`. Also never request `AmazonEKSClusterAdminPolicy` (`*`/`*`/`*`).
  - Legacy `aws-auth` mapping (`CONFIG_MAP` / `API_AND_CONFIG_MAP`): document IAM role ARN mapped to `kubehunt:readers` group in `aws-auth` `mapRoles`. KubeHunt never edits `aws-auth` itself (remains read-only).

### 2.4 Cloud API reads for EKS security context

From `DescribeCluster` (`GET /clusters/{name}` on EKS API; IAM `eks:DescribeCluster` on cluster ARN):

| Field on `cluster` object | Security use |
| --- | --- |
| `name`, `arn`, `version`, `platformVersion`, `status` (`ACTIVE`, `CREATING`, `UPDATING`, `DELETING`, `FAILED`) | Skip scans on `DELETING`/`CREATING` (`status != ACTIVE` -> mark cloud context `not_assessed` reason `"cluster status is X"`, still attempt K8s if endpoint reachable). `version` compared against supported standard-support floor (EKS.2 parameter `oldestVersionSupported` — fetched dynamically from control parameter, default verified `1.35` as of Dec 2026 — never hardcode as unchanging truth; store `SupportedFloorVersion` in cloud config with release notes). |
| `endpoint` | Expected Kubernetes API server URL. Bind `rest.Config.Host` to this value. `https://...` always. |
| `resourcesVpcConfig.vpcId`, `subnetIds`, `securityGroupIds`, `clusterSecurityGroupId` | Join K8s workloads/nodes to VPC & security group graph. `endpointPublicAccess`, `publicAccessCidrs` (sorted before rule evaluation), `endpointPrivateAccess` — EKS.1 & exposure rules. Also list effective Security Groups via `ec2:DescribeSecurityGroups` on `securityGroupIds` + `clusterSecurityGroupId` + VPC default SG. |
| `encryptionConfig[].provider.keyArn` (note: on K8s ≥1.28 `resources` is deprecated and always `["secrets"]` even though **all Kubernetes API data** is envelope-encrypted by default since March 2025 using KMS v2) | Call `kms:DescribeKey` on each `provider.keyArn` to read `KeyMetadata.KeyManager` (`"AWS"` = AWS-owned default key — **passes** base encryption requirement, `Info` note at most for CMK policy check; `"CUSTOMER"` = customer-managed CMK -> pass CMK rule + optionally `kms:GetKeyRotationStatus` + `KeyState` must be `"Enabled"`). **Never flag `encryptionConfig` missing `resources` on K8s ≥1.28.** For K8s ≤1.27 clusters only (extended support/legacy), pre-1.28 semantics applied — handle via version-gated branch. |
| `logging.clusterLogging[].types[]` & `enabled` | `audit` type enabled -> K10 / EKS.8 (`audit` required; also check `api`, `authenticator`, `controllerManager`, `scheduler` as optional hardening `Info` level). KubeHunt cloud audit-log push pipeline depends on `audit` enabled (or CloudTrail/Security Lake — Security Hub EKS.8 explicitly does NOT check Security Lake, document that difference). |
| `accessConfig.authenticationMode` | `CONFIG_MAP` -> legacy aws-auth unmanaged identity sprawl (Medium/Info hardening finding); `API_AND_CONFIG_MAP` -> mixed identity state (Info/Low, and relevant to privilege-escalation hazard via writable ConfigMaps in `API_AND_CONFIG_MAP` mode, see `04` EKS rule). `API` -> clean state. Also check `accessConfig.bootstrapClusterCreatorAdminPermissions` — when true creator IAM principal is cluster-admin via hidden access entry. |
| `identity.oidc.issuer` | Compare against IAM OIDC provider ARNs from `iam:ListOpenIDConnectProviders` + `iam:GetOpenIDConnectProvider` (exact URL match after trimming trailing `/`). If IRSA SA role trusts an OIDC issuer that does **not** match this cluster's issuer, flag cross-cluster OIDC trust misconfiguration (High). |
| `kubernetesNetworkConfig.ipFamily` (`ipv4`/`ipv6`) & `elasticLoadBalancing`? (`kubernetesNetworkConfig.elasticLoadBalancing.enabled` — newer EKS field; read if present) | IPv6 metadata addresses (`fd00:ec2::254` — already in K08 `metadataAddresses` alongside `169.254.169.254`). |
| `computeConfig.enabled` (EKS Auto Mode) | When `true`, mark EC2 Auto Scaling Group / custom launch template node checks `not_applicable` with reason `"EKS Auto Mode manages nodes"` rather than `failed` or `not_assessed`. |
| `upgradePolicy.supportType` (`STANDARD` vs `EXTENDED`) | `EXTENDED` costs more and misses non-security patches — finding Medium/Low. |
| `tags` | Ownership/team mapping (`internal/ownership` — allow mapping cloud `tags["team"]` / `tags["owner"]` into KubeHunt `ownership` precedence as lowest-priority fallback below asset label and namespace label; specify precedence in `11` and `14` docs). |
| `addons` via `ListAddons` / `DescribeAddons` (API `DescribeAddon` per addon name or batch `DescribeAddons` with names list — `DescribeAddons` batch API accepts `names` array reducing N+1 calls!) | Inventory `vpc-cni`, `kube-proxy`, `coredns`, `aws-ebs-csi-driver`, `aws-guardduty-agent` (if present -> external runtime monitoring context badge). Flag out-of-date managed addon versions against `DescribeAddonVersions` default compatible version (warning, Low/Info — never fail hard on preview Kubernetes versions where addon catalog query needs filter by `kubernetesVersion`). |
| `nodegroups` via `ListNodegroups` + `DescribeNodegroup` (N calls per cluster — parallelize max 5 with rate limiter, cache per scan): `amiType`, `releaseVersion`, `version`, `launchTemplate` (`id` or `name`, `version`), `instanceTypes`, `capacityType` (`ON_DEMAND`/`SPOT`), `diskSize`, `scalingConfig`, `updateConfig` (`maxUnavailable` / `maxUnavailablePercentage`), `taints` (`effect: NO_EXECUTE` vs `NO_SCHEDULE`), labels | Version skew vs control plane (`DescribeNodegroup.version` minor behind `cluster.version` — EKS.9 supported-version rule + version skew rule); custom AMI detection (`CUSTOM` amiType -> node OS image patch checks `NotAssessed` via EKS API, label partial coverage); SPOT nodes for stateful system workloads? Out of scope for security severity unless specific rule. **IMDSv2 checks:** when `launchTemplate` set, call `ec2:DescribeLaunchTemplateVersions` for exact `LaunchTemplateId` + `Versions: [nodegroup.LaunchTemplate.Version]` and read `LaunchTemplateData.MetadataOptions.HttpTokens` (`required` vs `optional`) and `HttpPutResponseHopLimit`. When no launch template (Amazon Linux/Bottlerocket default AMI managed nodegroup), EKS default AMI behavior applies — document exact assumption and mark unobservable cases `NotAssessed` rather than guessing IMDSv1! |

### 2.5 Load balancer exposure enrichment (maps cloud LB to K8s K06 exposure)

KubeHunt's `reach.Build` computes permitted Service/Ingress exposure inside K8s. On EKS:
- `elasticloadbalancing:DescribeLoadBalancers` -> filter `LoadBalancerAddresses` / `Scheme` (`internet-facing` vs `internal`), match to K8s via tags `elbv2.k8s.aws/cluster` or `kubernetes.io/cluster/<name>` (values `owned` or `shared`), or via `kubernetes.io/service-name` tag (`namespace/service`) and ingress tags on ALBs (`service.k8s.aws/stack` or ingress group tags — best-effort matching; unmatched internet-facing ELBs in the cluster VPC still create a finding if cluster VPC tags match and label `"LoadBalancer tag ownership: unmatched to K8s object — verify manually"`).
- `elasticloadbalancing:DescribeListeners` (batch `LoadBalancerArns` up to 20 ARNs per API call — use batching instead of N+1!) -> map `Port` + `Protocol` (`HTTP` without TLS cert on public-facing LB -> Medium exposure finding; `HTTPS` with `Certificates` -> check ACM cert expiry via `acm:DescribeCertificate` only if explicitly enabled — keep ACM optional Phase 2 to limit IAM scope). Also `DescribeRules` for listener default action redirect to HTTPS vs forward HTTP.
- Store LB data in `CloudState.LoadBalancers[]` so `reach` / network graph can attach cloud entry nodes (graph spec in `12`).

### 2.6 Minimum IAM policy for KubeHunt EKS scanning

Full JSON policy documents and Terraform module go in `appendix-iam-and-rbac-manifests.md` (and summarized in onboarding UI). Summary statement list:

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
      "Sid": "EC2NetworkAndTemplateRead",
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
      "Sid": "KMSKeyMetadataRead",
      "Effect": "Allow",
      "Action": ["kms:DescribeKey", "kms:GetKeyRotationStatus"],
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

Notes on IAM policy design:
- EC2 `Describe*` and ELB `Describe*` do **not** support resource-level permissions — `Resource: "*"` is required (standard AWS behavior; state this in UI so security reviewers don't think it's sloppy).
- IAM role/policy reads use `Resource: "*"` in the baseline policy because a cloud role policy path could live in any path prefix. Optionally narrow with `Condition: StringEqualsIfExists`? IAM resource tags condition on IAM GetRole requires tagging — keep simple `Resource: "*"` for read-only `iam:Get*`/`List*` (these do not allow creating, deleting, or modifying roles).
- Explicitly **excluded** from default policy: `iam:SimulatePrincipalPolicy` (IAM Access Analyzer / policy simulation is Phase 2 opt-in — requires extra permission and returns policy-evaluation results that must be labeled as simulated intent, not deployed truth), `sts:AssumeRole` (granted by role trust policy on the scan role itself, not on customer scanner policy unless role chaining cross-account — document separately), `securityhub:*` / `guardduty:*` (separate opt-in imports), `logs:*` (cloudwatch pull — Phase 2 optional audit export; preferred push to `/api/v1/ingest/audit/{name}` avoids `logs:GetLogEvents` permission), `cloudtrail:*` (optional trail discovery), `eks:StartInsightsRefresh` (IAM **Write** access-level action — never called by read-only scanner).
- Cross-account discovery (optional `organizations:ListAccounts` on management/delegated admin account): read-only list of member account IDs, then `sts:AssumeRole` with ExternalId into each member's `KubeHuntReadOnly` role. SCP denials on specific member accounts must be collected as per-account discovery warnings, never abort the entire org discovery.
- **EKS Pod Identity (added to baseline IAM above; important for K08 coverage):** `eks:ListPodIdentityAssociations` + `eks:DescribePodIdentityAssociation` (IAM actions confirmed via AWS EKS IAM reference and Datadog's verified CSM IAM docs) map `(namespace, serviceAccount)` -> `RoleArn` from EKS API — needed because **pods using EKS Pod Identity have NO `eks.amazonaws.com/role-arn` annotation on the K8s ServiceAccount**, so KubeHunt's existing annotation-based `KSCAN-K08-001`/`003` cannot see them without cloud API associations. Store associations in `CloudState.Identity.PodIdentityAssociations` (`namespace`, `serviceAccount`, `roleArn`, `associationId`, `tags`) and build graph edges `ServiceAccount -> IAMRole (via Pod Identity association)` in addition to IRSA annotation edges. When adding `Resource` scoping for `ListPodIdentityAssociations`/`DescribePodIdentityAssociation` on custom IAM policies, verify resource ARN format in AWS Service Authorization Reference (association operations use cluster ARN or association ARN — if `AccessDenied` occurs on specific association ARNs, scope statement Resource appropriately while keeping all other actions tight).
- **Comparison note — AWS-managed `SecurityAudit` policy (used by Datadog integration):** Datadog's AWS integration role commonly attaches AWS managed `SecurityAudit` plus ECR permissions. `SecurityAudit` grants read-only metadata across dozens of AWS services far beyond EKS (RDS, S3 config, VPC, CloudTrail, etc.). KubeHunt's custom policy above is narrower and explicitly documented action-by-action — prefer KubeHunt's custom policy in onboarding, and allow `SecurityAudit` only as a documented fallback for advanced users who already run it (`Info` note: `"Uses AWS managed SecurityAudit — broader read than KubeHunt needs"`).

### 2.7 AWS discovery & API throttling

- `eks:ListClusters` is regional: loop over enabled regions from a configured allowlist (never scan all 30+ commercial regions by default — default to regions explicitly listed by user, or regions where `eks:ListClusters` returns non-empty with parallel worker pool max 4). Filter regions via `DescribeRegions` only if auto-select-all is enabled (`AllRegionsOptIn` explicit toggle). Pagination via `nextToken`.
- Batch calls wherever supported (`DescribeAddons` with `names`, `DescribeListeners` with 20 ARNs, `DescribeTags` with 20 ARNs). For `DescribeSecurityGroups`, `ec2` supports up to `maxResults` pagination and multiple group IDs per call.
- Retry on `ThrottlingException`, `RequestLimitExceeded`, `TooManyRequestsException`, `ProvisionedThroughputExceededException` with exponential backoff + full jitter (base 250ms, max 15s, max 4 attempts), respecting `Retry-After` if present. Local per-account-per-region token bucket (`rate.NewLimiter(rate.Limit(20), 40)` for EC2 describes, `rate.Limit(10)` burst `20` for EKS `Describe*` — conservative defaults well under AWS per-account limits; make configurable under expert settings).
- Event-driven change signals (like Wiz EventBridge -> SQS) are **out of scope for Phase 1–3** (would require EventBridge rules, IAM permissions to write infra, and queue consumer infra). KubeHunt cloud scans remain scheduled (`schedule` cron / interval — reuses existing `internal/schedule`).

---

## 3. Google Cloud (GKE Standard, Autopilot, and self-managed on GCE)

### 3.1 Authentication — ADC, Workload Identity Federation (preferred), and OAuth tokens

GKE API server accepts Google OAuth2 access tokens issued for an authenticated Google identity (user via `gcloud` / auth plugin, or service account / federated principal). Authorization is via IAM (`roles/container.*` and `container.clusters.connect` for DNS endpoints) and/or Kubernetes RBAC (`ClusterRole`/`RoleBinding`).

In-process credential chain using `golang.org/x/oauth2/google`:

1. **Default Application Default Credentials (ADC):** `google.FindDefaultCredentialsWithParams(ctx, google.CredentialsParams{Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"}})` — respects `GOOGLE_APPLICATION_CREDENTIALS`, GCE/GKE metadata server credentials, and `external_account` ADC JSON (Workload Identity Federation).
2. **Workload Identity Federation (`external_account` config JSON — keyless, recommended for cross-cloud):**
   - Customer configures a GCP Workload Identity Pool + Provider trusting KubeHunt's OIDC issuer (or AWS STS `arn:aws:iam::...` principal via AWS Workload Identity Federation `subject_type_identifier` or OIDC token from KubeHunt's hub identity).
   - GCP STS endpoint `https://sts.googleapis.com/v1/token` exchanges subject token for a federated access token; with service account impersonation enabled (`serviceAccountImpersonationUrl: https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/<SA_EMAIL>:generateAccessToken`), `oauth2/google` handles impersonation token refresh automatically.
   - Required IAM roles:
     - On the service account: `roles/iam.serviceAccountTokenCreator` (granted to the principalSet/federated principal, scoped to the service account, not whole project).
     - On the project (or folder/org for discovery): `roles/container.clusterViewer` ("Kubernetes Engine Cluster Viewer" — verified to include `container.clusters.get` and `container.clusters.connect`; also needed `container.clusters.list` for discovery — **verify `container.clusters.list` is in `roles/container.clusterViewer` at implementation time via REST role JSON; if missing, create custom role with explicit permissions below**).
   - To avoid ambiguity, KubeHunt publishes a **custom IAM role** `kubehuntClusterViewer` with exact permissions:
     ```
     container.clusters.get
     container.clusters.list
     container.clusters.connect
     ```
     (Optional for IAM policy cross-check rule: `resourcemanager.projects.getIamPolicy` — off by default so project IAM policy read isn't mandatory.)
   - **Do NOT ask for `roles/container.admin` or `roles/owner` or `roles/viewer`** (`roles/viewer` reads every bucket/object/secret metadata in the project — far too broad).
   - **Do NOT require `container.clusters.getCredentials`** — official GKE docs specify that permission is for retrieving legacy client certificates or static passwords. OAuth token authentication does not need it. Also note legacy basic auth removed in GKE 1.19 and client certificates disabled by default on new clusters — KubeHunt never asks for client certificates.
3. **Explicit service account JSON key (`credentials` file):** supported via `GOOGLE_APPLICATION_CREDENTIALS` path or uploaded SA JSON secret (stored encrypted — `03`), but shown as "Legacy / not recommended — use Workload Identity Federation" in wizard (mirrors Google's own guidance and Datadog/Wiz moves to keyless federation).
4. **Exec plugin kubeconfig fallback (`gke-gcloud-auth-plugin` via `--allow-exec-credential`):** works only for admin-run CLI (`kubehunt scan cluster --context ... --allow-exec-credential`) where admin has installed `gke-gcloud-auth-plugin` and `gcloud`. Do not use in multi-user web console.

### 3.2 GKE endpoint types (critical December 2026 change)

From official GKE API server authentication docs (`api-server-authentication`):

- **DNS-based endpoint:** HTTPS endpoint backed by Google Front End, **default in GKE 1.38+ and in Google Cloud console**, presents a certificate chaining to a **public Google CA** (not the cluster-specific CA). Requires IAM permission **`container.clusters.connect`** (in addition to Kubernetes RBAC or IAM-based authorization) — requests without it get **HTTP 403** from GKE's IAM check even if K8s RBAC allows.
- **IP-based endpoint:** classic `https://<ip>:443` endpoint authenticated by cluster CA certificate (`certificate-authority-data` in kubeconfig).
- KubeHunt client construction:
  - Always connect to `https://` endpoint with system roots + cluster CA pool if cluster CA provided (client-go `rest.Config.CAData` replaces system roots — careful! In client-go, setting `CAData` **overrides** system root CAs. If using a **DNS-based public-CA endpoint**, leave `CAData` nil unless cluster CA is needed so system public roots verify the Google CA certificate. For IP-based endpoint, set `CAData = base64DecodedClusterCA` from GKE `masterAuth.clusterCaCertificate`). Specify this branch explicitly in code review checklist and unit-test both modes.
  - Wrap transport with token provider using `oauth2.Transport{Source: cred.TokenSource}`? Remember `configureREST` wraps `readOnlyTransport` outermost and preserves prior `WrapTransport` — so compose: `baseWrap := func(rt http.RoundTripper) http.RoundTripper { return &oauth2.Transport{Source: cred.TokenSource, Base: rt} }` assigned before `configureREST` -> `oauth2.Transport` adds `Authorization: Bearer <google-oauth2-token>` (auto-refreshing with expiry margin built into `oauth2.ReuseTokenSource`), and `readOnlyTransport` outermost enforces `GET`/`HEAD` + subresource blocks.

### 3.3 Cluster discovery across projects and locations

- `GET https://container.googleapis.com/v1/{parent=projects/*/locations/*}/clusters` with `parent = "projects/<PROJECT_ID>/locations/-"`: **location `"-"` wildcard matches all zones and all regions** (verified in GKE REST `clusters.list` reference and `cluster_service.proto` `ListClustersRequest` — old `project_id`/`zone` body/query params are deprecated).
- Required IAM permission on parent: `container.clusters.list`, OAuth scope `https://www.googleapis.com/auth/cloud-platform`.
- Partial results: `ListClustersResponse.missing_zones` lists zones/locations that could not be queried -> **must be recorded in `CloudState.Gaps` and reported as partial cloud discovery**, not treated as "cluster doesn't exist anymore".
- Quota/billing project pitfall: `projects/<id>/locations/-` requests can fail with misleading `SERVICE_DISABLED` when the Kubernetes Engine API is enabled in the *quota/billing project* of ADC but disabled for that resource project, or quota project not set. Surface the exact error message + link to enable `container.googleapis.com` in target project (and set `X-Goog-User-Project` header to configured `quotaProject` only when admin configured a billing/quota project explicitly — never bill unexpected quota to an arbitrary project without config).
- Project enumeration across folder/org (optional Phase 2): `cloudresourcemanager.googleapis.com/v3` `projects.search` or `folders.list` / `organizations` hierarchy — only when user provides folder/org scope and grants `resourcemanager.projects.get` (`roles/browser` or custom role — avoid `roles/browser` by using custom role `resourcemanager.projects.get`). Otherwise user lists project IDs explicitly in wizard/config (Phase 1 default).

### 3.4 GKE cluster configuration reads (field-level mapping for rules)

REST `Cluster` object (`projects.locations.clusters.get` or from list item):

| JSON field | Exact values / notes | Security relevance |
| --- | --- | --- |
| `name`, `selfLink`, `id` (internal GKE cluster UUID — distinct from `id` of other resources), `endpoint`, `locations` / `location`, `zone` (deprecated use `location`), `status` | `selfLink` format `https://container.googleapis.com/v1/projects/<proj>/locations/<loc>/clusters/<name>` — canonical identity | Identity & location (zone vs region: `location` can be `us-central1` (regional) or `us-central1-a` (zonal — check length/suffix or `zone` field / regex `^[a-z]+-[a-z]+\d-[a-z]$` to detect zonal vs regional location); display "Zonal" vs "Regional" topology as availability context, Low/Info if single-zone prod cluster tagged critical — not a compliance failure by default. |
| `securityPostureConfig.mode` | `MODE_UNSPECIFIED`, `DISABLED`, `BASIC`, `ENTERPRISE` — **official v1 REST docs mark `ENTERPRISE` as deprecated** ("Security Posture Enterprise features are no longer supported") | Rule checks `mode == "DISABLED"` (or unset on clusters <1.27 where posture auditing unavailable -> `NotApplicable`/version-gated). Do **not** treat `ENTERPRISE` requirement as a pass criterion or write checks requiring Enterprise features. |
| `securityPostureConfig.vulnerabilityMode` | `VULNERABILITY_MODE_UNSPECIFIED`, `VULNERABILITY_DISABLED`, `VULNERABILITY_BASIC` (deprecated), `VULNERABILITY_ENTERPRISE` (deprecated) — v1 REST docs mark `vulnerabilityMode` deprecated ("Vulnerability scanning is no longer supported" in native posture — moved to SCC / Artifact Analysis pricing) | **Do not write a rule failing clusters for `vulnerabilityMode == VULNERABILITY_DISABLED`.** KubeHunt already has its own deterministic image CVE scanner (`--images`) and can optionally import SCC vulnerability findings. Use SCC posture source status check instead (`10` native research §4). |
| `privateClusterConfig` | `enablePrivateNodes` (bool), `enablePrivateEndpoint` (bool), `privateEndpoint` IP, `masterIpv4CidrBlock`, `masterGlobalAccessConfig`? (field `masterGlobalAccessConfig.enabled`), `masterAuthorizedNetworksConfig` (`enabled`, `cidrBlocks[]` with `displayName`, `cidrBlock`) | `enablePrivateNodes == false` -> nodes have public IPs (Medium exposure finding). `enablePrivateEndpoint == false` -> control plane public endpoint exposed (Low/Medium — public endpoint w/ strong IAM+RBAC is legitimate; pair with `masterAuthorizedNetworksConfig`! Rule: public endpoint enabled AND `masterAuthorizedNetworksConfig.enabled == false` (or CIDR `0.0.0.0/0`) = High public unfiltered exposure finding; public endpoint + restrictive authorized networks = `Info`/pass per policy parameter — differentiate from AWS EKS.1 which fails on *any* public endpoint. Document exact policy parameter `allowPublicEndpointWithAuthorizedNetworks` default `true` — KubeHunt's stance is reachable-by-design + least exposure, with explicit explanation). |
| `networkConfig` | `networkMode` (`VPC_NATIVE` vs legacy `ROUTES`), `datapathProvider` (`DATAPATH_PROVIDER_UNSPECIFIED` vs `ADVANCED_DATAPATH` = Dataplane V2 based on Cilium/eBPF!), `provider` / `dataplaneVersion`? | **Critical false-positive trap:** `addonsConfig.networkPolicyConfig.disabled == true` does **not** mean NetworkPolicy is unenforced when `networkConfig.datapathProvider == "ADVANCED_DATAPATH"` (GKE Dataplane V2 enforces NetworkPolicy without Calico networkPolicy addon!). K05 network reachability rules also rely on K8s `NetworkPolicy` objects — Dataplane V2 honors `networking.k8s.io/v1` NetworkPolicy. Standard: network policy enforcement present iff (`networkPolicyConfig` addon enabled) OR (`networkConfig.datapathProvider == ADVANCED_DATAPATH`); note Dataplane V2 specifics (FQDN NetworkPolicy / Cilium CRDs out of KubeHunt's current scope -> note in K05 limitations). |
| `addonsConfig` | `httpLoadBalancing`, `horizontalPodAutoscaling`, `kubernetesDashboard` (**legacy GKE Kubernetes Dashboard addon — `disabled: false` is an insecure dashboard exposure finding if dashboard addon enabled — high-severity classic CIS GKE check**), `networkPolicyConfig` | Legacy `kubernetesDashboard` addon enabled -> Medium/High finding (deprecated GKE addon superseded by Cloud Console; CIS GKE Benchmark checks dashboard addon disabled). |
| `workloadIdentityConfig` & node pool `config.workloadMetadataConfig` | `workloadIdentityConfig.workloadPool` (e.g. `<project>.svc.id.goog` — empty string means Workload Identity disabled at cluster level). NodeConfig `workloadMetadataConfig.mode` enum (v1): `MODE_UNSPECIFIED`, `GCE_METADATA` ("Expose all Compute Engine metadata to pods"), `GKE_METADATA` ("Run the GKE Metadata Server on the node. Requires Workload Identity to be enabled at the cluster level"). **`EXPOSE` belongs to the deprecated v1beta1 `nodeMetadata` field, NOT `mode`.** | Rule: cluster `workloadPool` non-empty and node pool `mode == "GCE_METADATA"` (or unset `MODE_UNSPECIFIED` on non-Autopilot pools where WI not configured on pool -> exposes GCE metadata to pods instead of GKE metadata server) -> High finding (pods can steal node GCE SA token via metadata server). On `GKE_METADATA`, metadata server already filters node-metadata sensitive endpoints. Also correlate with K08 annotations `iam.gke.io/gcp-service-account` — if K8s SA annotated for GKE SA while node pool is `GCE_METADATA`, token fetch path may bypass metadata-server impersonation filtering. Autopilot manages node `config` — ignore nodeConfig `mode` on Autopilot (`NotApplicable` with reason). |
| `databaseEncryption` | `state` (`ENCRYPTED` / `DECRYPTED` / `ENCRYPTION_IN_PROGRESS` / etc.), `keyName` (KMS cryptokey resource name) | `state != "ENCRYPTED"` on GKE clusters where KMS application-layer secrets encryption applies -> finding (note GKE version requirement for DatabaseEncryption — only present when configured; if absent, check GKE etcd encryption defaults — GCP encrypts disks/etcd at rest by default with Google-managed keys, so absent `databaseEncryption` means Google-managed encryption at rest still applies! Distinguish **Google-managed default encryption** vs **customer-managed KMS `databaseEncryption` (CMEK)**: base check passes for either; CMEK-only policy rule is a parameterized compliance control default off for general OWASP mapping and on only in specific CIS/customer framework profile where CIS specifies CMEK. Verify exact CIS GKE benchmark control wording before mapping to CIS section ID — don't mislabel!). |
| `binaryAuthorization` / `binaryAuthorizationConfig` | In newer GKE REST v1 `binaryAuthorization` deprecated in favor of per-cluster `BinaryAuthorization` project-level policy or `binaryAuthorization.evaluationMode` (`PROJECT_SINGLETON_POLICY_ENFORCE` / `POLICY_EVALUATION`?) — verify against pinned `google.golang.org/api/container/v1` struct field at implementation time | Record raw string mode in `CloudState.BinaryAuthorizationMode`; only emit rule once verified against pinned struct — never guess struct field names in code without compiling against pinned `container/v1`. |
| `legacyAbac.enabled`, `masterAuth` | `legacyAbac.enabled == true` -> High (legacy ABAC grants broad access, bypasses fine-grained RBAC — CIS control). `masterAuth.username`/`password` basic auth & `clientCertificateConfig` — legacy auth should be disabled. | Legacy ABAC enabled or basic auth enabled -> High finding. |
| `shieldedInstanceConfig` (at `nodeConfig` or top-level cluster default — check `Cluster.nodeConfig.shieldedInstanceConfig` and node pool `config.shieldedInstanceConfig`) | `enableSecureBoot`, `enableIntegrityMonitoring` | Secure boot disabled on node pools -> Medium finding (CIS GKE control; note GKE enables Shielded GKE Nodes by default for new node pools on supported versions — version-gate applicability and exclude Confidential-only documented exceptions). |
| `confidentialNodes` / node pool `confidentialNodes.enabled` | Opt-in Confidential Computing | Report in `CloudState` inventory attributes only (never a posture failure if disabled — defense-in-depth attribute). |
| `releaseChannel.channel` | `UNSPECIFIED`, `RAPID`, `REGULAR`, `STABLE` | `channel == "UNSPECIFIED"` (static version cluster) -> Low/Medium finding (no automatic version upgrades -> falls out of support). |
| `management.autoUpgrade` (node pool `management.autoUpgrade`) & `management.upgradeOptions` | `autoUpgrade: true` vs false on Standard node pools | Node pool auto-upgrade disabled -> Medium finding (nodes don't get security patches automatically; AWS Security Hub EKS.9 analogue). On Autopilot managed automatically -> `NotApplicable`/pass platform note. Also check `maintenancePolicy.window` configured (if auto-upgrade enabled without maintenance window, Google performs anytime — Low/Info finding). |
| `loggingService` / `loggingConfig` & Cloud Audit Logs | GKE writes Kubernetes Admin Activity and Kubernetes audit logs (Data Access for GKE/K8s per GKE audit policy) to Cloud Logging in `_Default` bucket (default retention ~30 days; Admin Activity free and `_Required` bucket 400-day retention for Google Admin Activity — distinguish `_Required` vs Kubernetes audit in `_Default`!). | KubeHunt K10 is about API server audit policy; on GKE, API server audit logs to Cloud Logging are built-in and cannot be disabled by user — **never fail GKE for not exposing `kube-apiserver` `--audit-policy-file` flags** (K07/K10 already only check explicit flags when control-plane pods are visible!). Add GKE-specific check for Cloud Logging log router sink shipping GKE audit logs to long-term retention (`storage.buckets` CMEK / sink existence only if user grants `logging.sinks.list` — optional permission off by default; otherwise mark control `NotAssessed` or manual `Note` per `compliance.Control.Note`!). |

### 3.5 GKE native posture integration (optional external evidence, never native pass)

- Enablement field `securityPostureConfig.mode == "BASIC"` gives GKE Security Posture workload configuration auditing (requires **GKE 1.27+** and Container Security API `containersecurity.googleapis.com` enabled; standard tier no extra charge; findings take **up to 30 minutes** to appear; see `10`).
- GKE native CIS benchmark posture (legacy Compliance dashboard) **stopped displaying compliance violation results on June 30, 2025** — replacement is **Security Command Center Premium or Enterprise** compliance reporting (CIS GKE 1.7 and CIS GKE 1.9 frameworks listed in SCC `compliance-manager-frameworks` docs).
- KubeHunt integration standard:
  1. If `containersecurity.googleapis.com` enabled and user opts into SCC import (IAM role `roles/securitycenter.findingsViewer` — least privilege, lets principal list findings without reading other SCC settings? Verify exact permission `securitycenter.findings.list` on organization/folder/project; SCC findings often require listing at organization/folder level depending on source resource location — document scope requirement clearly in wizard), call `securitycenter.googleapis.com/v2/.../sources/-/findings` with filter on source display name `GKE Security Posture` and `state="ACTIVE"` (SCC filter syntax — verify exact field `sourceProperties.source_display_name` or parent `sources/-` with `filter: state="ACTIVE"` plus client-side source check to avoid syntax errors across SCC API versions — prefer `parent` scoped query with minimal safe filter `state="ACTIVE"` and filter source display name client-side unless exact filter field is verified).
  2. Map findings class (`MISCONFIGURATION`, `VULNERABILITY`, `THREAT`) into `cloud_evidence` with `source: "gcp-scc"`, `external_id: finding.name`, `last_observed_at: finding.eventTime` and `read_at` timestamp. Display with badge `GCP SCC` and source freshness warning if `eventTime` older than 2 hours.
  3. **Deduplication with KubeHunt native rules:** never create two findings for the same underlying issue. Store external SCC findings in the separate `cloud_evidence` table (not `findings`), render them in a "Native cloud posture findings" tab/panel with cross-link to overlapping KubeHunt findings, and map them **only to `Control.Partial`** in compliance controls (can confirm failure, never confirm pass). This avoids double-counting in severity KPIs — a major flaw many aggregators make.

---

## 4. Microsoft Azure (AKS Standard, AKS Automatic, self-managed on Azure VMs, Arc)

### 4.1 Authentication — `azidentity` chain, keyless-first

Use `github.com/Azure/azure-sdk-for-go/sdk/azidentity` `TokenCredential` implementations (each implements `GetToken(ctx, policy.TokenRequestOptions)` with `azcore` token refresh caching and `expires_on` margins built-in):

1. **Running on Azure (recommended):** `azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{ClientID: clientID})` (user-assigned managed identity `ClientID` optional; system-assigned when empty). Works on Azure VM / VMSS (including KubeHunt on an Azure VM) or AKS pod with Workload Identity via `NewWorkloadIdentityCredential` below.
2. **Running on AKS (keyless):** `azidentity.NewWorkloadIdentityCredential(&azidentity.WorkloadIdentityCredentialOptions{TenantID: ..., ClientID: ..., TokenFilePath: ...})` — reads projected service-account token file (default path env `AZURE_FEDERATED_TOKEN_FILE`) and exchanges with Entra for ARM scope `https://management.azure.com/.default` and K8s audience `https://management.core.windows.net/`? **Important distinction (AKS Entra audience):**
   - ARM management API audience: `https://management.azure.com/.default` (or `azcore` `management.azure.com` cloud endpoint `.default` — for non-public Azure clouds use `cloud.Configuration` ActiveDirectoryAuthorityHost & ARM audience).
   - **Kubernetes API audience for AKS Entra tokens:** historically `6dae42f8-4368-4678-94ff-3960e28e3630` (Azure Kubernetes Service AAD server app ID!) — verify current AKS Entra token audience requirement before hardcoding! Let's note explicitly: kubelogin obtains tokens with `--server-id` defaulting to `6dae42f8-4368-4678-94ff-3960e28e3630` (the AKS Entra server app client ID) OR audience `https://management.core.windows.net/` depending on kubelogin mode/version — **do not hardcode without verifying from live `az aks get-credentials` kubeconfig `exec.args` for managed Entra clusters**. Standard solution: **obtain the kubeconfig `exec` configuration from ARM `listClusterUserCredential`** and execute its exact semantics in-process: read `exec` block `command`/`args` from returned kubeconfig (`az aks get-credentials` on AKS 1.24+ produces `exec` with `command: kubelogin`, `args` including `get-token`, `--login`, `--server-id`, `--tenant-id`, `--client-id` etc.) and map known non-interactive kubelogin modes to in-process `azidentity` calls:
     - mode `managedidentity` -> `ManagedIdentityCredential` with `--client-id` -> token for audience from `--server-id` (or scope `<server-id>/.default`).
     - mode `workloadidentity` -> `WorkloadIdentityCredential` with `--client-id`/`--tenant-id` (from env or args) -> token for `<server-id>/.default` scope.
     - mode `spn` with `--client-secret` (env reference) -> `ClientSecretCredential`.
     - mode `azurecli` -> only allowed if running `az` CLI explicitly permitted? Never run `az` subprocess in server mode — return clear unsupported-in-server-mode message instructing admin to use managed identity / workload identity / service principal federation.
     - mode `devicecode` / interactive -> forbidden in background/server scans (requires human browser sign-in; token refresh fails after cache expiry without TTY).
   - This kubeconfig-exec-to-TokenCredential mapping is **the** robust way to handle AKS Entra parameters because Microsoft/kubelogin may change `server-id` / tenant / environment values across AKS versions, and ARM's `listClusterUserCredential` returns the exact `exec` args configured for that cluster. Include unit tests with captured (redacted) AKS kubeconfig exec blocks for modes `managedidentity`, `workloadidentity`, `spn`, `azurecli` (must reject cleanly without spawning `az`).

### 4.2 Token & kubeconfig lifecycle rules on Azure

- Use **ARM `listClusterUserCredential`** (`Microsoft.ContainerService/managedClusters/listClusterUserCredential/action`) — **never** `listClusterAdminCredential` (`Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action`), which returns the local admin certificate even bypassing Entra ID.
- `az aks get-credentials` user (`clusterUser`) vs admin (`clusterAdmin`):
  - For clusters with Entra managed integration, `clusterUser` kubeconfig contains `exec` (`kubelogin`) and `user` token flow — needs Entra ID RBAC (`Azure Kubernetes Service RBAC Reader` or custom role with dataActions) or native K8s RBAC ClusterRoleBinding mapped to Entra object ID / group.
  - For legacy non-Entra clusters, `listClusterUserCredential` returns a `clusterUser` kubeconfig with a client certificate/embedded kubeconfig user mapped to built-in K8s `ClusterRoleBinding` (`4be50a40-...`? Do not hardcode GUIDs — inspect live kubeconfig: non-Entra `clusterUser` kubeconfig has embedded client cert/key for `clusterUser` user bound to read-write? Historically AKS non-AAD `clusterUser` gets `roleBinding` to `cluster-admin` or read-only? Actually on AKS non-AAD, `clusterUser` gets `cluster-admin` ClusterRoleBinding named with `crb-...` / `4be...` — **do not claim** user kubeconfig is least-privileged on non-Entra AKS!). **Standard rule:** for non-Entra AKS clusters where `listClusterUserCredential` embeds client certificates with cluster-admin RBAC, flag `Preflight` permission level as `Elevated / cluster-admin` in red/amber UI and require explicit admin confirmation before scanning with it; strongly recommend enabling Microsoft Entra integration + Azure RBAC (with `disableLocalAccounts: true`) for scanner identity.
- kubeconfig user credential TTL: Entra tokens (~1h, refreshed via `azidentity` — no expiry problem when we mint tokens in-process). Embedded client certificates from `listClusterUserCredential` on non-Entra AKS have fixed validity (days/long-lived cert material) — store encrypted at rest (`03`) and show certificate expiry date in UI (`notAfter` parsed from `client-certificate-data` x509). Never log certificate private keys.
- Role assignment propagation delays: Microsoft docs state Entra role assignments can take **up to 5 minutes** (and Azure RBAC role assignments generally up to 10 minutes in some services, e.g. Key Vault role assignments up to 10 minutes per AKS Workload Identity doc!). Preflight "Test connection" immediately after customer grants a role must retry 403s gracefully for up to 90 seconds with friendly `"Permission granted — waiting for Azure RBAC propagation (can take up to 5–10 minutes)..."` status rather than declaring permanent failure on attempt #1. Also AKS Entra authorization tenant constraint: **tenant configured for AKS Entra authentication must equal the subscription's Entra tenant** for AKS Entra ID authorization webhook (document cross-tenant limitation).

### 4.3 Entra authorization roles & least-privilege custom Azure role (dataActions)

Built-in AKS Entra authorization roles (`concepts-cluster-authorization`, `entra-id-authorization` — verified):

| Built-in role | What it grants | Problem for KubeHunt |
| --- | --- | --- |
| `Azure Kubernetes Service RBAC Reader` | `get,list,watch` on most namespace objects; **does NOT allow viewing Roles, RoleBindings, or Secrets** | K02 RBAC analysis fails (`not_assessed`). Never recommend alone. |
| `Azure Kubernetes Service RBAC Writer` | Read/write most namespace objects (excludes roles/rolebindings but allows Secrets & pods as any SA -> privilege escalation) | Write access + Secrets read — unacceptable. |
| `Azure Kubernetes Service RBAC Admin` | Namespace admin | Too broad. |
| `Azure Kubernetes Service RBAC Cluster Admin` | `*` on everything | Super-user. Never recommend. |

**Standard: custom Azure role definition `"KubeHunt Kubernetes Reader"`** using `Microsoft.ContainerService/managedClusters/` dataActions (pattern verified from `entra-id-authorization` doc: `"Microsoft.ContainerService/managedClusters/apps/deployments/read"`), plus **native Kubernetes `kubehunt-readonly` ClusterRoleBinding** when cluster uses pure Kubernetes RBAC. Provide BOTH in onboarding wizard depending on `properties.aadProfile.enableAzureRbac`:
- When `aadProfile.enableAzureRbac == true` (default on AKS Automatic, optional on AKS Standard via `--enable-azure-rbac`): create custom role definition with exact `dataActions` (verify exact `<apiGroupPath>` strings for core `v1` vs grouped `rbac.authorization.k8s.io` against `Microsoft.ContainerService` resource provider operations reference `resource-provider-operations#microsoftcontainerservice` at implementation time — doc says `Microsoft.ContainerService/managedClusters/<api-group>/<resource>/read`; core group is `v1` or empty segment — **unit-test via Azure `GET .../providers/Microsoft.Authorization/roleDefinitions` or preflight probe and fall back to reporting any 403 `Forbidden` resource explicitly rather than silently skipping**). Also assign ARM management-plane actions (`Actions` array, not dataActions): `Microsoft.ContainerService/managedClusters/read`, `Microsoft.ContainerService/managedClusters/listClusterUserCredential/action` — note `listClusterUserCredential/action` is an ARM `action` (non-`read`) so it must be in `Actions` of custom role. Read-only scanners need this single specific `/action` permission; it only returns user credentials, never admin credentials (still sensitive — document!).
- When native Kubernetes RBAC: bind `kubehunt-readonly` ClusterRole (from `03`) to Entra group/user object ID via `ClusterRoleBinding` subject `kind: Group, name: "<entra-group-object-id>"` (group object IDs preferred over UPNs because `kubelogin`/Entra tokens carry group object IDs in `groups` claim — and SPN with >200 groups hits overage; KubeHunt managed identities/SPNs typically have 1 group so fine, still document the >200-group overage limit).
- Namespace scope: Azure role assignments can be scoped to `$AKS_ID/namespaces/<namespace>` for `Azure Kubernetes Service RBAC Reader/Writer`, and custom K8s `RoleBinding` can be created per namespace instead of `ClusterRoleBinding`. If user chooses namespace-restricted access, KubeHunt must scan ONLY the allowed namespaces (`Namespaces` scope on `ScanOptions`) and set `state.Cluster.NamespaceScope` accordingly so `CrossNamespace` rules report partial — never scan all namespaces with errors and report fake 100%.

### 4.4 Azure discovery — Azure Resource Graph first, ARM pagination second

Avoid N+1 ARM calls across subscriptions (Microsoft Azure throttles ARM requests per principal and per subscription — HTTP `429` with `Retry-After`).

1. **Primary discovery via Azure Resource Graph (ARG)** (`POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources` with `{"query": "...", "subscriptions": [...]}`): IAM `Microsoft.ResourceGraph/resources/read` (`Reader` role or custom role). KQL query:
   ```kusto
   resources
   | where type =~ 'microsoft.containerservice/managedclusters'
   | project id, name, resourceGroup, subscriptionId, location, tags,
             kubernetesVersion = tostring(properties.kubernetesVersion),
             provisioningState = tostring(properties.provisioningState),
             fqdn = tostring(properties.fqdn),
             privateFqdn = tostring(properties.privateFQDN),
             aadEnabled = properties.aadProfile.enableAzureRbac,
             localAccountsDisabled = properties.disableLocalAccounts
   ```
   ARG paginates with `$skipToken` — loop until absent, cap pages at safety limit (e.g. 100 pages), respect 429 `Retry-After`.
2. **Fallback via ARM REST/SDK:** `azcontainer` `ManagedClustersClient.NewListAllPager` — **note** `ListAll` enumerates across subscriptions only if credential is multi-tenant / multiple subscriptions? ARM `ListAll` on `ManagedClustersClient` lists across all subscriptions accessible to the caller — with `azidentity` credential tied to a single default subscription, SDK `NewListBySubscriptionPager` per explicitly configured subscription ID list is deterministic and avoids cross-tenant surprises. Standard: user provides explicit `subscriptionIds` list (or uses ARG across chosen subscriptions) — iterate subscriptions sequentially or pool max 4, page `maxpage` via SDK pager. Handle `410 Gone`? No — handle `429 Too Many Requests` with `Retry-After` (default 5s if header missing) and `nextLink` pagination (`SKiptoken` URL fragment — let SDK pager handle URL encoding rather than hand-building query URLs).
3. **Arc-connected clusters:** optionally list `microsoft.kubernetes/connectedclusters` in ARG for Arc inventory and mark `platform: "arc-connected"` (scanned via M1/M2 direct reachability or M4 relay — never assume direct kubeconfig from ARG works for Arc).

### 4.5 AKS ARM `properties` fields -> security rules (exact verified fields)

| JSON property (from ARM `managedClusters`) | Semantics | Rule guidance |
| --- | --- | --- |
| `kubernetesVersion` | e.g. `"1.32.6"` | Supported version check (`upgradeSettings` / AKS supported versions API `Microsoft.ContainerService/locations/{location}/kubernetesVersionDefaults` or `outboundDependencies`? Use configured minimum supported floor, updated per release — never hardcode stale version list in rule code). Also `currentKubernetesVersion` upgrade minor skew across node pools (`agentPoolProfiles[].kubernetesVersion` vs cluster `kubernetesVersion` — kubelet/control-plane minor version skew rule: Kubernetes policy allows kubelet to be up to 3 minor versions behind kube-apiserver in 1.28+ N-3 skew support; check exact supported skew matrix and flag node pools > N-3 or behind control plane minor by >=2 as Low/Medium drift — configurable parameter). |
| `provisioningState` | `Succeeded`, `Failed`, `Updating`, `Creating`, `Deleting`, `Canceled` | Only `Succeeded` = normal scan; `Failed`/`Updating` -> record warning in scan context (`K8s` scan may still succeed); `Deleting`/`Creating` -> skip with explicit reason. |
| `fqdn`, `privateFQDN`, `privateFqdn` (`privateFQDN` is ARM field name — use SDK struct `PrivateFQDN`) | Public vs private cluster API FQDN. Also `apiServerAccessProfile` | `apiServerAccessProfile` fields: `enablePrivateCluster` (bool), `privateDNSZoneMode` (`System` vs `Custom` — custom private DNS zone in customer subscription is better isolation, Info only), `authorizedIPRanges` ([]string), `enablePrivateClusterPublicFQDN` (`publicFQDN` enabled on private cluster — still requires network reachability & RBAC), `disableRunCommand` (`apiServerAccessProfile.disableRunCommand` — **CIS/Defender recommendation: Run Command should be disabled** because `az aks command invoke` bypasses API server RBAC/network restrictions to run `kubectl` from Microsoft-managed infrastructure! Rule `KSCAN-AKS-...` when `disableRunCommand != true` -> Medium finding. Verify field on `APIServerAccessProfile` — `disableRunCommand` is real AKS REST field). |
| `disableLocalAccounts` | bool — local admin kubeconfig accounts (`clusterAdmin` cert) disabled | If `false` on Entra-integrated cluster -> High/Medium finding (bypasses Entra Conditional Access & audit identity — set severity High when `aadProfile.managed == true`, Low/Info on legacy non-Entra where local accounts are the only auth mechanism so don't create noise; or separate rules for `localAccountsEnabledOnEntraCluster` vs `legacyAuthOnly`). |
| `aadProfile` | `managed` (bool), `enableAzureRbac` (bool), `adminGroupObjectIds` ([]string), `tenantID`, `managedIdentity`? | `aadProfile.managed != true` -> Medium (Entra ID not integrated -> local cert auth only). `aadProfile.adminGroupObjectIds` empty -> Info/Manual note (no Entra group designated for cluster-admin — verify via Azure RBAC assignments instead; never assume empty admin groups = open access). |
| `identity` (`type` = `SystemAssigned`/`UserAssigned`/`None`) & `identityProfile` | Cluster control-plane managed identity; `identityProfile.kubeletidentity` (`clientId`, `objectId`, `resourceId`); `servicePrincipalProfile` on legacy clusters | `servicePrincipalProfile` non-empty on new/legacy cluster means service principal secret used by control plane instead of managed identity -> Low/Medium hygiene finding (CIS AKS checks managed identity for control plane). Kubelet managed identity (`identityProfile.kubeletidentity`) exists -> good context for node pull identity. Also `kubeletIdentity` user-assigned MI vs system-assigned: user-assigned shared across pools can over-share permissions -> Info context only. |
| `securityProfile` | `workloadIdentity` (`enabled` bool — **verify path**: `securityProfile.workloadIdentity.enabled` is AKS API property; newer API versions also `securityProfile.workloadIdentity` — compile-check against pinned `armcontainerservice` struct), `nodeRestrictions`? (Kubelet node restriction admission plugin enabled via `securityProfile`? Verify field names at build time), `defender` (`securityMonitoring.enabled` — Defender sensor profile), `imageCleaner` (`enabled`, `intervalHours` — KubeHunt-specific image cleaner for removing vulnerable images from node disk! Enabled `imageCleaner.enabled: true` is a nice hygiene check Low). | Workload Identity enabled -> pass base; disabled -> Low/Medium (encourages Workload Identity adoption & links to K08 cloud lateral movement). `securityProfile.defender.securityMonitoring.enabled` -> external runtime monitoring context badge (like GuardDuty agent). |
| `oidcIssuerProfile` | `enabled` (bool), `issuerURL` | Required for Entra Workload Identity; if disabled while pods need Entra tokens -> Low finding. Use `issuerURL` (`https://{region}.oic.prod-aks.azure.com/{tenant}/{guid}/`) to match against Entra Federated Identity Credentials via Microsoft Graph? Graph requires extra `Microsoft Graph Application.Read.All` permission — **do NOT require Graph directory permissions for Phase 1–2**. Instead record OIDC issuer URL and verify SA annotations + pod labels in K8s API only (`azure.workload.identity/client-id` annotation on SA + `azure.workload.identity/use: "true"` label on pod template — KubeHunt K08 annotation list already checks `azure.workload.identity/client-id`, extend with label-presence rule because AKS mutating admission webhook only injects federated token volume when pod has label `azure.workload.identity/use: "true"`! If SA has `azure.workload.identity/client-id` annotation **but pod template lacks label `azure.workload.identity/use: "true"`**, workload identity token is NOT projected -> workload either fails to auth or falls back to IMDS node identity — **High-value Medium finding `KSCAN-AKS-...` / K08 extension!**). |
| `addonProfiles` (or extensions API for new addons — check `addonProfiles` keys) | `omsagent` (`enabled` — Azure Monitor Logs agent / Container Insights), `azurepolicy` (`enabled` — Azure Policy addon), `azureKeyvaultSecretsProvider` (`enabled`, `config.enableSecretRotation`, `config.rotationPollInterval`), `httpApplicationRouting` (**`httpApplicationRouting` addon enabled creates public DNS + ingress without auth — disable -> Low/Medium security finding — classic CIS AKS check!**), `kubeDashboard` (deprecated — AKS deprecated Kubernetes dashboard addon — if enabled -> Low/Medium), `azureMonitorProfile`? (`metrics` Prometheus managed) | Azure Policy addon disabled -> Medium (aligns with Defender data plane hardening). Key Vault CSI enabled with `enableSecretRotation != "true"` -> Low/Info hygiene finding. `httpApplicationRouting` enabled -> Medium finding (CIS AKS Benchmark checks HTTP application routing disabled). |
| `networkProfile` | `networkPlugin` (`azure`, `kubenet`, `cilium` — Azure CNI powered by Cilium when `networkPlugin == "azure"` + `networkDataplane == "cilium"`, or `networkPlugin == "cilium"` in newer API), `networkPolicy` (`azure` / `calico` / `cilium` / empty/none), `networkDataplane` (`azure` vs `cilium` — Cilium dataplane enforces NetworkPolicy via eBPF when `networkDataplane == "cilium"`), `podCidr`, `serviceCidr`, `dockerBridgeCidr`, `outboundType` (`loadBalancer` vs `userDefinedRouting` vs `managedNATGateway` — `userDefinedRouting` allows egress firewalling — optional Low/Info check if customer requires egress firewall). | **Same false-positive trap as GKE Dataplane V2:** with Azure CNI Cilium dataplane (`networkDataplane == "cilium"`), NetworkPolicy is enforced by Cilium — check `networkPolicy` addon setting AND `networkDataplane` before claiming network policies are not enforced. Also KubeHunt's K05 evaluates `NetworkPolicy` objects directly (policy intent), not plugin health — report plugin capability separately in `CloudState.Network` context. |
| `agentPoolProfiles[]` | `name`, `osType` (`Linux`/`Windows`), `osSKU` (`Ubuntu`/`AzureLinux`/`CBLMariner`/`Windows...`), `vmSize`, `count`, `minCount`/`maxCount`, `enableAutoScaling`, `mode` (`System`/`User` — System node pool hosts `kube-system` critical pods; taints `CriticalAddonsOnly=true:NoSchedule` expected on System pools -> Info/Low finding when System pool untainted because user workloads can schedule onto system node pool — CIS AKS check "System node pool taints" — verify CIS AKS wording before CIS mapping), `vnetSubnetID`, `podSubnetID`, `maxPods`, `enableNodePublicIP` (**node pool nodes get public IPs — `enableNodePublicIP: true` or `nodePublicIPPrefixID` -> Medium finding**), `enableUltraSSD`? not security, `osDiskType` (`Ephemeral` vs `Managed`), `osDiskEncryptionSetID` or `diskEncryptionSetID` (CMK disk encryption), `securityProfile`? node pool taints `SecurityOnly`? Stick to documented fields above; compile-check all struct field names against pinned `armcontainerservice` version before coding. |
| `autoUpgradeProfile` & `maintenanceWindow` / `maintenanceWindows` | `upgradeChannel` (`rapid`, `stable`, `patch`, `node-image`, `none`/empty) | `upgradeChannel` empty/`none` (manual) -> Medium finding (AKS doesn't auto-upgrade cluster version; node image patching still recommended via `node-image` or maintenance window). Also check scheduled maintenance window configured (`maintenanceWindow` or `maintenanceWindows` in newer API versions — code defensively against pinned API version structs). |
| `windowsProfile` / Linux/Windows mixed pools | Windows nodes don't support all Linux pod security fields (`runAsNonRoot`, seccomp profiles differ on Windows!). | **Critical cross-platform false-positive trap for K01:** Windows containers ignore/cannot use Linux `runAsNonRoot` semantics the same way — scope K01 Linux-specific rules to workloads that do not schedule onto Windows nodes (`nodeSelector: kubernetes.io/os: linux` or windows tolerations / cluster OS detection — Windows pods have `nodeSelector` `kubernetes.io/os: windows` or image/OS labels; also Windows container securityContext is different). Phase 1 note in rule limitations: mark rules evaluating Windows-scheduled workloads as partial until OS-specific evaluation added (`04` rule standard explicitly requires checking `kubernetes.io/os`). |
| Diagnostic settings (`Microsoft.Insights/diagnosticSettings` child resources on AKS resource ID) | Logs `category` values: **`kube-audit`** (all API server audit events incl. `get`/`list` — can be very expensive), **`kube-audit-admin`** (excludes `get`/`list` — Microsoft recommended cost-saving default). Destinations: Log Analytics workspace (`workspaceId`) with `resourceSpecific` mode? In ARM diagnostic settings REST, destination property is `properties.workspaceId` (resource-specific mode chosen via `properties.logAnalyticsDestinationType: "Dedicated"` — verify exact property name in `armmonitor` `DiagnosticSetting` struct at build time; when omitted = Azure diagnostics mode -> `AzureDiagnostics` table filtered by `Category`). Tables in resource-specific mode: **`AKSAudit`** (for `kube-audit`), **`AKSAuditAdmin`** (for `kube-audit-admin`), **`AKSControlPlane`** (`AKSControlPlane` category). Legacy mode table: `AzureDiagnostics`. Event Hub destination: `properties.eventHubAuthorizationRuleId` + `eventHubName`. | `KSCAN-AKS-...` audit logging enabled rule: at least one Diagnostic Setting has `enabled: true` log entry for `kube-audit` or `kube-audit-admin` (or allLogs? No — AKS audit logs are in specific categories `kube-audit` / `kube-audit-admin`; `allLogs` category group in Azure Monitor diagnostic settings includes categories in `categoryGroups` — support categoryGroup `audit` if present or explicit `category` values). Recommend `kube-audit` when ingesting into KubeHunt `detect` so `get`/`list` secret-access signals are visible; if only `kube-audit-admin` enabled, audit signal coverage is **partial** (`01`/`10` cross-reference; K10 API audit rule reports `evaluated` for AKS settings auditability or `partial` reason `"kube-audit-admin excludes get/list reads"`). |

### 4.6 Microsoft Defender for Cloud & Azure Policy status reads (optional)

- Defender for Containers plan enablement: ARM `Microsoft.Security/pricings` child resource under subscription scope: `GET /subscriptions/{subscriptionId}/providers/Microsoft.Security/pricings/Containers` (`pricingName` `"Containers"` — `tier` = `"Standard"` vs `"Free"` and `subPlan` = `"DefenderForContainers"` vs legacy `"DefenderForKubernetes"` — verify exact subPlan enum values via `armsecurity` struct at build time). IAM action `Microsoft.Security/pricings/read` (include in Azure custom role `Actions` if rule enabled).
- Security assessments / recommendations (Defender CIS benchmark & policy recommendations) via Azure Resource Graph (`securityresources` table: `securityresources | where type == "microsoft.security/assessments"` — efficient, single query, `Microsoft.Security/assessments/read` permission or ARG security resource visibility) — map as external evidence (`source: "azure-defender"`), never native pass. Also provides **Secure Score** (`microsoft.security/secureScores`) as an optional external KPI context card — do not replace KubeHunt's own compliance score with Microsoft's Secure Score (label clearly `"Microsoft Secure Score"`).
- Defender hardening recommendation names verified from Microsoft Learn (`kubernetes-workload-protections`): e.g. `"Privileged containers should be avoided"`, `"Running containers as root user should be avoided"`, `"Usage of host networking and ports should be restricted"`, `"Kubernetes clusters should disable automounting API credentials"`, `"Container images should be deployed from trusted registries only"` (requires parameter `trusted registries` — if required parameters unconfigured, Defender marks resources unhealthy — great example for KubeHunt parameter rules in `04`!). Note Defender excludes Microsoft components in `kube-system` from policy noncompliance — KubeHunt's K01 rules do NOT exclude `kube-system` silently, so cross-source discrepancy is expected and explained in UX.

---

## 5. Cluster identity, deduplication, and linking to `clusters.id`

A common multi-cloud bug: connecting to the same cluster once by private IP URL, once by public DNS URL, and once via relay creates three separate "clusters" in history with separate findings (tripling findings and resetting `first_seen` dates). Conversely, using `server` URL as identity merges different clusters behind the same LB.

### Standard identity hierarchy

1. **Cluster canonical cloud ID (`cloud_clusters.native_id`, unique per account+provider):**
   - AWS: EKS cluster ARN — `arn:aws:eks:<region>:<accountId>:cluster/<name>` (stable across public/private endpoint toggles).
   - GCP: canonical project/location/name — `projects/<projectNumber>/locations/<location>/clusters/<name>` (use numeric `projectNumber`? Prefer `projectId` string because GCP `projectId` is immutable too — GCP project IDs are globally unique and never reused; both fine. Standardize on `projects/<projectId>/locations/<location>/clusters/<name>` so it's human-readable and matches API `name` path).
   - Azure: lowercased ARM resource ID — `strings.ToLower("/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.ContainerService/managedClusters/<name>")` (Azure resource IDs are case-insensitive; always lowercase for key equality).
2. **Cross-mode identity proof (`kube-system` namespace UID):** when KubeHunt connects to any cluster, fetch `GET /api/v1/namespaces/kube-system` (single `get` on namespaces — already required by `Namespaces` list/get) and compute `kubeSystemUID = ns.UID`. Two endpoints presenting the same `kube-system` UID are the **same Kubernetes cluster**, even if one connection is a relay, one is a public IP, and one is an Azure Arc FQDN. Also compute cluster CA SHA-256 fingerprint from `restConfig.TLSClientConfig.CAData` (or server cert chain leaf raw bytes SHA-256 on TLS handshake via `GetCertificate` callback storing fingerprint — optional verification only; **never** weaken TLS verification with a custom `GetCertificate` that skips default verification — if inspecting cert chain, use `VerifyConnection` callback *in addition to* standard verification, never replacing default verification!). Use `kube-system` UID as secondary dedup key:
   - Store `kube_system_uid` in `clusters` (new nullable column in migration `0014` — migration number check: latest on `b010c15` is `0013_images.sql`, so next migration is **`0014_cloud_environments.sql`**).
   - When linking a `CloudCluster` to an existing `clusters` row: match first by `native_id` (persisted mapping in `cloud_clusters.cluster_id`), else match by `kube_system_uid` if a `clusters` row with same `kube_system_uid` already exists (and merge mapping into existing `clusters.id` so history/first_seen/tickets continue!). If `clusters.id` is `SHA256` hash — check how `clusters.id` is generated on `b010c15`: inspect `internal/store/sql.go` or `scans.go`/`history` for cluster ID generation and hook into that exact function rather than inventing a second ID scheme.
3. **Display name vs unique key:** display name = `<cloud-cluster-name>` plus context (`AWS eu-north-1 · acct 864336760739` or `prod-eks`). Store `name` for display (`clusterTarget.name` unique key in `console.targets` — for multi-context cloud scans, give each configured cloud target a unique `web.Cluster.Name` like `aws/prod` or `gke/prod-eu`, never rely on ambiguous bare cluster name `prod` across clouds).
4. **Namespace UID dedup across restore/disaster recovery:** if a cluster is deleted and recreated with the same name (new `kube-system` UID, possibly same ARN for AKS/EKS name!), do not silently merge old findings into the new cluster's history as "resolved -> new". On scan, if `kube_system_uid` differs from previously stored `kube_system_uid` for `CloudCluster`: mark environment as `"Cluster was recreated (kube-system UID changed)"`, create a **new** `clusters.id` generation (or suffix cluster UUID with epoch `createdAt` from EKS `createdAt` / GKE `createTime` / AKS creation timestamp — EKS `DescribeCluster.createdAt` and GKE `createTime` change on recreation even if name is same!). **Include cloud creation timestamp (`createdAt`/`createTime` or Azure resource `createdTime` when populated) in `native_identity_key`** to distinguish delete-and-recreate with same name. Then link old cluster as retired (KubeHunt `store` has retirement/state concepts — check `store/clusters` or `history` retirement handling and use it).

---

## 6. Sources

AWS:
- EKS access entries & authentication modes: https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html
- EKS access policy permissions (exact tables for `AmazonEKSViewPolicy`, `AmazonEKSAdminViewPolicy`, `AmazonEKSClusterAdminPolicy`, etc.): https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.html
- EKS `cluster-authentication` & IAM best practices (`aws eks get-token`, `k8s-aws-v1.`, `x-amz-eks-cluster-name`, 15m TTL, 60s presign expiry, NTP): https://docs.aws.amazon.com/eks/latest/userguide/cluster-authentication.html , https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html
- EKS default envelope encryption (K8s 1.28+, March 5 2025, KMS v2, AWS-owned key default, `EncryptionConfig.resources` deprecated) & What's New: https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html , https://aws.amazon.com/about-aws/whats-new/2025/03/amazon-eks-envelope-encrypts-kubernetes-api-data-default/ , https://docs.aws.amazon.com/eks/latest/APIReference/API_EncryptionConfig.html
- EKS IRSA & cross-account role chaining: https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html , https://docs.aws.amazon.com/eks/latest/userguide/encrypt-k8s-secrets.html
- EKS Cluster Insights (`ListInsights` `POST /clusters/{name}/insights`, `DescribeInsight`, IAM `eks:ListInsights`/`eks:DescribeInsight`, refresh every 24h, categories): https://docs.aws.amazon.com/eks/latest/userguide/cluster-insights.html
- EKS cluster endpoint access & public access CIDRs: https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html

Google Cloud:
- GKE API server authentication (DNS-based endpoint default GKE 1.38+, Google Front End public CA cert, `container.clusters.connect`, `gke-gcloud-auth-plugin`, basic auth removed GKE 1.19, client certs disabled default): https://docs.cloud.google.com/kubernetes-engine/docs/how-to/api-server-authentication
- GKE `projects.locations.clusters.list` (`locations/-` wildcard, `container.clusters.list`, `missing_zones`): https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters/list (Google blog on GKE 1.26 auth plugin split: https://cloud.google.com/blog/products/containers-kubernetes/kubectl-auth-changes-in-gke , deprecation: https://docs.cloud.google.com/kubernetes-engine/docs/deprecations/auth-plugin )
- GKE `NodeConfig` REST v1 (`workloadMetadataConfig.mode` enum `GCE_METADATA` vs `GKE_METADATA`) and v1beta1 (`nodeMetadata` `EXPOSE` deprecated): https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1/NodeConfig , https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1beta1/NodeConfig
- GKE `Cluster` REST v1 (`securityPostureConfig.mode` `BASIC`/`DISABLED`/`ENTERPRISE` deprecated; `vulnerabilityMode` deprecated): https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters
- GKE Security Posture dashboard concepts (GKE 1.27+, Container Security API, up to 30 min appearance, `BASIC` tier free): https://docs.cloud.google.com/kubernetes-engine/docs/concepts/about-security-posture-dashboard
- GKE CIS benchmark guidance (prefer CIS GKE Benchmark over generic CIS Kubernetes Benchmark, `kube-bench` for worker nodes): https://docs.cloud.google.com/kubernetes-engine/docs/concepts/cis-benchmarks
- GKE Compliance dashboard deprecation June 30, 2025 & replacement via SCC Premium/Enterprise: https://docs.cloud.google.com/kubernetes-engine/docs/deprecations/posture-management-deprecation
- SCC Compliance Manager CIS GKE 1.7 / 1.9 frameworks: https://docs.cloud.google.com/security-command-center/docs/compliance-manager-frameworks

Microsoft Azure:
- AKS identity concepts (5 identity scenarios; Entra integration vs local accounts; Azure RBAC vs K8s RBAC; cluster vs kubelet managed identity; Workload ID vs deprecated AAD Pod Identity; AKS Automatic preconfigured defaults): https://learn.microsoft.com/en-us/azure/aks/concepts-identity
- AKS cluster authorization & custom role `dataActions` pattern (`Microsoft.ContainerService/managedClusters/.../read`) + namespace-scoped assignments + role assignment up to 5m propagation + same-tenant requirement: https://learn.microsoft.com/en-us/azure/aks/concepts-cluster-authorization , https://learn.microsoft.com/en-us/azure/aks/entra-id-authorization
- AKS `kubelogin` exec plugin (AKS 1.24+ exec kubeconfig default, client-go legacy auth removed in K8s 1.26, modes): https://learn.microsoft.com/en-us/azure/aks/kubelogin-authentication , https://azure.github.io/kubelogin/concepts/exec-plugin.html
- AKS Workload Identity deployment (OIDC issuer URL pattern `https://{region}.oic.prod-aks.azure.com/...`, federated credential subject `system:serviceaccount:<ns>:<sa>`, audience `api://AzureADTokenExchange`, SA annotation `azure.workload.identity/client-id`, pod label `azure.workload.identity/use: "true"`, role assignment propagation up to 10m): https://learn.microsoft.com/en-us/azure/aks/workload-identity-deploy-cluster
- AKS Workload Identity overview: https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview
- AKS monitoring, diagnostic settings categories (`kube-audit`, `kube-audit-admin`), tables `AKSAudit`, `AKSAuditAdmin`, `AzureDiagnostics`, cost notes: https://learn.microsoft.com/en-us/azure/aks/monitor-aks , https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-containerservice-managedclusters-logs , https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit , https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksauditadmin
- Azure Arc cluster connect (`az connectedk8s proxy`, roles, SPN >200 group overage error): https://learn.microsoft.com/en-us/azure/azure-arc/kubernetes/cluster-connect
