# 01 — Architecture and Connection Models Standard

**Normative scope:** How KubeHunt connects to Kubernetes clusters running on AWS, GCP, and Azure; how the scan pipeline integrates with `app.Scanner` and `kubeclient.Provider`; how tokens are refreshed during a scan; and how private clusters are reached when direct network access is impossible.

---

## 1. Design decision summary

KubeHunt's architecture on `b010c15` is deliberately simple and auditable:

- `app.Scanner` (`internal/app/scanner.go`) calls `scanner.Clients.Connect(ctx, kubeclient.Options{...})` where `Clients` is the interface `kubeclient.Provider`:
  ```go
  type Provider interface {
      Connect(context.Context, Options) (Connection, error)
  }
  type Connection struct {
      Client      kubernetes.Interface
      ContextName string
      ClusterName string
      Server      string
  }
  ```
- It then runs `Collector.Collect(...)` -> `Rules.Evaluate(...)` -> `GraphBuilder.Build(...)` -> `Correlator.Evaluate(...)` -> `custom.Apply(...)` -> `reach.Build(...)` -> optional `Images` and `Code` -> `risk.Apply(...)` -> `insights.Analyze(...)`.
- `readOnlyTransport` wraps the Kubernetes HTTP transport **outside** `previousWrap`, guaranteeing that even credential/auth wrappers underneath cannot issue non-`GET`/`HEAD` requests or reach blocked subresource paths.

### Decision

**Primary mode for Phases 1–3 is *agentless remote cloud+cluster scanning* from the KubeHunt server.** KubeHunt itself holds cloud credentials, lists cloud clusters, obtains short-lived Kubernetes bearer tokens in-process, and reads both the cloud control plane API and the Kubernetes API over read-only channels.

We **do not** adopt a mandatory per-node DaemonSet, privileged host mounts, eBPF runtime sensors, or `nodes/proxy` kubelet scraping as the default for cloud posture scanning. This matches:

- KubeHunt's `client.go` security boundary (`nodes/proxy` and `pods/exec` are already blocked in code).
- GKE Autopilot and EKS Fargate / EKS Auto Mode constraints where users cannot run privileged host-level node agents anyway (`10-vendor-research-native-cloud-posture.md`).
- The core differentiator: one deterministic Go binary, local/offline-capable rule evaluation, cross-cloud K8s + IAM graph reasoning without shipping customer Kubernetes inventory to a third-party SaaS (the self-hosted counterpoint to Snyk Cloud, Wiz SaaS, and Datadog SaaS — see Part 2 research).

We **do** define two optional extension modes, gated behind separate phases:

1. **Phase 3 — In-cluster Outbound Relay (`kubehunt relay` mode):** for private-only clusters whose API endpoint is inside a customer's VPC/VNet and unreachable from KubeHunt's server (equivalent to Snyk Broker's connectivity topology or Kubescape's in-cluster operator, but strictly outbound-initiated and read-only). Detailed in §6.
2. **Evidence Import (Phase 2+):** ingest external posture and runtime evidence (AWS Security Hub / GuardDuty / EKS Insights, GCP SCC `GKE Security Posture` findings, Azure Defender for Cloud recommendations, user-run `kube-bench --json` output) as labeled external evidence, plus push-based Kubernetes audit logs to the **already existing** endpoint `/api/v1/ingest/audit/{name}` (`internal/web/signals.go` / `ingestPrefix`, permission `auth.Ingest`).

---

## 2. Three control planes, one deterministic result

Every cloud cluster scan reads from up to three planes. Keep them strictly separated in code and data model so coverage gaps stay attributable:

| Plane | What it reads | Client | Transport enforcement | Failure handling |
| --- | --- | --- | --- | --- |
| **A. Cloud control-plane API** | EKS `DescribeCluster`/`ListInsights`, nodegroups, SGs/VPCs, IAM trust & policies, KMS key metadata; GKE `projects.locations.clusters.get`, node pools, IAM policy / SA metadata, SCC findings (optional); AKS ARM `managedClusters` properties, diagnostic settings, Azure Policy assignment states (optional), Azure RBAC role definitions. | Official cloud SDK/REST clients (see `02`), injected with read-only credential provider | Cloud SDK IAM allowlist + code-level method allowlist (`ReadOnlyCloudClient` interface methods only — never expose raw AWS/Azure `client.Invoke` or generic `az` shell exec to rules) | Per-operation gaps appended to `CloudState.Gaps` -> mapped to `state.Gaps` for `engine.assess`; partial scan proceeds if K8s API succeeds. |
| **B. Kubernetes API** | The 19 `InventoryKinds` (namespaces, pods, workload templates, RBAC roles/bindings/clusterroles/clusterrolebindings, service accounts, services, ingresses, network policies, validating admission policies/bindings/webhooks). Optional `nodes` list only in Phase 3+ with explicit opt-in (see `03`). | `client-go` via `kubeclient.Provider` | **Non-bypassable** `readOnlyTransport` (`GET`/`HEAD` only, blocked subresource paths), HTTPS-only `validateClusterTransport`, 30s per-request timeout (`configureREST`), `User-Agent: kubehunt/<version>` | Existing `state.Gaps` + `AllowPartial` logic. Existing `observed` semantics in `clusters` prevent marking unseen kinds' findings resolved. |
| **C. Evidence / Log import (optional)** | Audit logs pushed to `/api/v1/ingest/audit/{name}` (existing `detect.Service`); optional imported kube-bench JSON or native cloud findings. | HTTP ingest handler / cloud import readers | Ingest permission `auth.Ingest`, `detect.LargestBody` (10 MiB), `detect.PerMinute` (100,000 events/min), external import size caps | Never silently treated as fresh when stale: every external evidence record carries `observed_at` and source; UI displays age (`14`); stale evidence never suppresses or resolves native findings. |

### Invariant: reproducibility via snapshot persistence

For one scan run, KubeHunt's cloud rules must evaluate **only** against a single immutable `domain.CloudState` value captured during that run (not call cloud APIs from inside rule `Evaluate`). Rules run multiple times per framework evaluation, and calling cloud APIs inside `Evaluate` would (a) violate determinism within one run and (b) multiply API calls by 3–4x.

Persist the normalized `CloudState` JSON in a scan snapshot table (`cloud_scan_contexts` in `05`) so:

- Re-running compliance mappings or report generation for historical scan `id` uses the exact same cloud facts.
- Tests construct fixtures with hand-written `CloudState` structs — **zero cloud credentials or network mocks needed to unit-test rules** (`internal/rules/builtin/*` pattern today).

---

## 3. Clean integration seam with `app.Scanner` and `kubeclient`

### 3.1 Extending `kubeclient.Options` and `DefaultProvider`

Current `kubeclient.Options`:
```go
type Options struct {
    Kubeconfig          string
    Context             string
    AllowExecCredential bool
}
```

Standard extension (additive, backwards-compatible with CLI scan/serve):
```go
type Options struct {
    Kubeconfig          string
    Context             string
    AllowExecCredential bool
    // Cloud, when non-nil, instructs the provider to mint credentials in-process
    // for the cloud cluster and never reads kubeconfig or runs exec binaries.
    Cloud *CloudAccess
}

type CloudAccess struct {
    Provider       string // "aws" | "gcp" | "azure"
    ClusterID      string // cloud-native ID (EKS ARN, GKE selfLink/name path, AKS ARM resource ID)
    Region         string // AWS region / GCP location / Azure location (for endpoint & signing)
    Endpoint       string // expected API server URL from cloud API (already validated)
    CACertData     []byte // cluster CA from cloud DescribeCluster / kubeconfig (nil for public-CA DNS endpoint)
    CredentialRef  string // reference into CloudCredentialResolver, never raw secret material
    // Resolved by CloudClientFactory at Connect time; kept unexported/opaque to domain JSON.
}
```

Rules for `DefaultProvider.Connect`:

1. **Never write a temporary kubeconfig file containing cloud tokens or refresh tokens to disk.** Build `*rest.Config` directly in memory.
2. **Never relax `validateClusterTransport`:** `server` must be `https://` with a hostname, and `InsecureSkipTLSVerify` must remain `false`. For cloud clusters, additionally verify that `restConfig.Host` matches the `Endpoint` reported by the cloud control-plane API for that `ClusterID` (anti-spoofing: a cloud kubeconfig stored in `cloud_accounts` metadata could otherwise be tampered to point to an attacker server while presenting a real token — see `03` SSRF/endpoint-binding rules).
3. **Always apply `configureREST(restConfig)` last.** `configureREST` sets `Timeout = 30s`, `UserAgent = "kubehunt/<version>"`, and wraps `readOnlyTransport` outermost. Cloud token refresh must be implemented as a `WrapTransport` **inside** `readOnlyTransport` (i.e., set `restConfig.WrapTransport` with the token-refresh wrapper *before* calling `configureREST`, because `configureREST` captures the prior `WrapTransport` and chains `readOnlyTransport{next: chained}` around it). Because `readOnlyTransport` is the outermost wrapper, even a buggy or compromised token refresher cannot turn a rejected `GET` into a `POST`.
4. **`AllowExecCredential` remains `false` by default.** Native cloud token minting (§3.2) eliminates the need to run `aws`, `gke-gcloud-auth-plugin`, or `kubelogin` subprocesses. Keep `--allow-exec-credential` only for the legacy kubeconfig-CLI path, which must never run `exec` when KubeHunt is serving untrusted users with only `scan` permission — `exec` runs arbitrary local commands from kubeconfig. **Hardening requirement for Phase 1:** kubeconfig `exec` must be disabled whenever the cluster definition comes from a non-admin (`Scan` permission) API call; only static admins via `--config` or `Configure`+`Administer` may enable it.

### 3.2 Token refresh during scans (critical: EKS tokens last ~15 minutes)

An EKS cluster with thousands of namespaces can take longer than 15 minutes to scan, plus image CVE layer fetching. A static `restConfig.BearerToken` expires mid-scan and turns the rest of the collection into `401 Unauthorized` gaps.

**Standard: per-request refreshing `WrapTransport` with single-flight caching.**

```go
type refreshingTokenSource struct {
    mint    func(ctx context.Context) (token string, expiry time.Time, err error)
    mu      sync.Mutex
    token   string
    expiry  time.Time
    clock   func() time.Time
}

// tokenWithRefresh returns a cached token unless it expires within the refresh margin.
func (s *refreshingTokenSource) tokenWithRefresh(ctx context.Context) (string, error) {
    s.mu.Lock()
    defer s.mu.Unlock()
    margin := 2 * time.Minute // EKS: refresh 2m before 15m TTL (after 13m)
    if s.token != "" && s.clock().Before(s.expiry.Add(-margin)) {
        return s.token, nil
    }
    // Single-flight inside mutex: concurrent collectors share one token mint.
    tok, exp, err := s.mint(ctx)
    if err != nil {
        return "", err
    }
    s.token, s.expiry = tok, exp
    return tok, nil
}
```

`WrapTransport` wraps each outbound request with a cloned request header (`req.Clone(req.Context())` — never mutate shared headers in place; race tests will catch it) setting `Authorization: Bearer <fresh>`. If a request receives HTTP `401` and the token was not just minted, clear the cached token once and retry once (bounded single retry — never loop on 401).

Clock skew: EKS token signing requires NTP-synchronized clocks (AWS SigV4 tolerance roughly 5 minutes; see `02`). If `mint` fails due to `InvalidSignatureException` or clock-skew errors, surface an explicit actionable error: `"cloud credential time skew: check server clock/NTP synchronization (EKS STS signing tolerance ~5m)"` without leaking the presigned URL (presigned URLs are bearer credentials until used/expired).

### 3.3 Where `CloudState` attaches in `app.Scanner`

Minimal-change, high-cohesion modification to `internal/app/scanner.go`:

- Add to `Scanner` struct:
  ```go
  CloudCollectors map[string]CloudCollector // keyed by "aws", "gcp", "azure"
  ```
  where:
  ```go
  type CloudCollector interface {
      Collect(ctx context.Context, spec CloudScanSpec) (domain.CloudState, error)
  }
  ```
- Add `Cloud *CloudScanSpec` to `app.ScanOptions` (nil for existing kubeconfig scans — zero behavior change).
- In `Scan`, after `Connect` succeeds and `Collect` finishes: if `options.Cloud != nil` and the matching `CloudCollectors` entry exists, run `cloudCollector.Collect(ctx, *options.Cloud)` with its own time budget (default 90s, configurable, bounded by overall scan timeout), store into `state.Cloud` (a pointer field `Cloud *CloudState` on `domain.ClusterState`, serialized in `ClusterState` JSON), and append synthetic cloud gap kinds to `state.Gaps` for every failed or skipped cloud read family.
- Rules evaluate through the existing `engine.Engine` (`04` defines how `assess` consumes cloud gaps and how non-OWASP cloud rules are covered without breaking `validateMetadata`).

If `CloudCollectors` has no entry for the provider, append a cloud-level gap and continue K8s scanning with `CoveragePartial` / `CoverageNotAssessed` for cloud controls — never panic and never abort the K8s scan just because the optional cloud plane failed.

---

## 4. Connection modes matrix

| Mode | K8s API reachability needed from KubeHunt host | Cloud API access needed | Privileged in-cluster workload? | Target phase | Use case |
| --- | --- | --- | --- | --- | --- |
| **M1 — Direct public endpoint** | KubeHunt host egress to cluster public HTTPS endpoint (443 or provider port). For EKS, `publicAccessCidrs` must include KubeHunt host's egress IP (`POST /32` or corporate NAT CIDR — do NOT tell users `0.0.0.0/0` to make it work!). For GKE private nodes w/ public endpoint, master authorized networks must include egress CIDR. For AKS public endpoint with `authorizedIPRanges`, KubeHunt egress IP must be allowed. | Yes (read-only cloud IAM). | No | Phase 1 | Managed K8s with public API endpoint + IP allowlist. |
| **M2 — Private VPC/VNet reachability** | KubeHunt server deployed inside a peered network / same VPC / VPN / Direct Connect / Cloud Interconnect / ExpressRoute; resolves and reaches `endpointPrivateAccess` (EKS), private endpoint IP (GKE), or private FQDN (AKS). | Yes (cloud API over VPC endpoints/PrivateLink where available). | No | Phase 1–2 | Production private EKS/GKE/AKS clusters. KubeHunt's EC2 demo server itself can run inside a peered VPC. |
| **M3 — PrivateLink / PSC endpoint service (SaaS-like customer-hosted deployment)** | Only relevant when KubeHunt is offered as a managed service connecting into customer VPCs via AWS PrivateLink / GCP Private Service Connect / Azure Private Link Service endpoints. In Phase 1 document customer self-hosted VPN/VPC topology; PL/PSC endpoint service automation is Phase 4. | Yes | No | Phase 4 | Hosted multi-tenant KubeHunt deployment. |
| **M4 — In-cluster Outbound Relay (`kubehunt relay`)** | No inbound access to cluster needed; relay Deployment inside cluster initiates outbound HTTPS (TCP 443) to KubeHunt server. | Optional from relay itself using IRSA / GKE WI / Azure WI — KubeHunt cloud control-plane calls can originate *inside* the relay if cloud egress requires VPC. | Only a non-privileged Deployment (1–2 replicas, `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `drop: [ALL]` caps, no host mounts). | Phase 3 | Private air-gapped-ish VPCs with no VPN/peering to KubeHunt; multi-cluster fan-in from customer accounts into one hub KubeHunt. |
| **M5 — Azure Arc Cluster Connect** | For Arc-enabled clusters: `az connectedk8s proxy` opens a local proxy to `https://localhost:<port>` via Azure Relay outbound from cluster Arc agent. | Entra token + Azure Relay access (`Azure Arc Enabled Kubernetes Cluster User Role`, `Azure Arc Kubernetes Reader`). | Uses customer's existing Arc agents (`Azure Arc` connectedk8s). | Phase 3 (support via relay preferred) | Arc-connected clusters (including EKS/GKE clusters onboarded to Azure Arc). Note constraints in §7. |
| **M6 — Offline / imported kubeconfig JSON snapshot** | KubeHunt reads a JSON dump of normalized inventory captured elsewhere (e.g., `kubehunt collect --output inventory.json` run by an admin on a bastion). | None at analysis time. | No | Phase 2.5 (cheap to add on normalized model) | Air-gapped clusters with USB/file transfer only. Mark findings `State` tracking isolated per target and `Evidence` external. |

### Connectivity decision tree (mandatory UX logic in onboarding wizard — `11`)

1. Does cloud `DescribeCluster`/`clusters.get`/`managedClusters.get` report a private endpoint? Offer M2 ("Is KubeHunt able to reach this private IP? Test TCP 443") and M4 ("Install outbound relay in this cluster").
2. If cluster is public-only or public+private: test reachability from KubeHunt server before asking for credentials? (No — TCP dial to API server host:port before credentials verifies network path without needing a token; show `"API endpoint reachable at https://host:port (TLS verified)"` vs `"Connection timed out — add KubeHunt egress IP X.X.X.X to authorized CIDRs"`). Discovering KubeHunt's own public egress IP must use a *configured* explicit endpoint or instruct the user how to check (`curl https://checkip.amazonaws.com` documented — never silently send cloud metadata to an external IP-echo service from the backend without explicit admin action!). Standard: KubeHunt backend **never** calls external IP-lookup websites on its own. Instead display the configured public egress CIDR hint or ask the admin for their NAT egress IP in wizard step 2.

---

## 5. Cloud API vs K8s API responsibilities (avoiding redundant load)

Follow this division so we do not hammer customer API servers or AWS/GCP/Azure rate limits:

- **Inventory of namespaced and cluster K8s objects comes from the Kubernetes API (client-go)** via existing collectors — consistent across clouds and self-managed VMs.
- **Cloud-specific cluster configuration, network boundaries, IAM bindings, key management, and lifecycle/version settings come from Cloud APIs.** Do not scrape K8s `ConfigMap` objects like `aws-auth` or `kube-system/cilium-config`? Actually `configmaps` read is currently NOT in KubeHunt's 19 inventory kinds. Adding `configmaps` list has a big security implication (ConfigMaps frequently hold tokens and secrets-like config). **Standard: do NOT add cluster-wide ConfigMaps read to the default ClusterRole.** For the specific `aws-auth` check (§4 of `04`), either read `aws-auth` by exact name via `GET /api/v1/namespaces/kube-system/configmaps/aws-auth` (a `get`-by-name permission on a single named ConfigMap — note AWS itself documents that `list` cannot be name-filtered by RBAC, whereas `get` with `resourceNames: ["aws-auth"]` IS supported by K8s RBAC for `get` — verify: K8s RBAC `resourceNames` with `get` works because `Get` carries the object name in the URL; `list` requests have no name unless field selector metadata.name is honored — Kubernetes authorizes `list` with `resourceNames` ONLY when `metadata.name` field selector is present per AWS's own note on Argo CD policy above!). Prefer **cloud API `DescribeCluster.accessConfig.authenticationMode`** for the auth-mode check (zero ConfigMap read needed!) and reserve `get` on `kube-system/aws-auth` only for an explicit opt-in deep-check role. This is much cleaner and uses `DescribeCluster` which we already fetch.

---

## 6. Phase 3 — In-cluster Outbound Relay standard (`kubehunt relay`)

Design reference points from research: Snyk Broker outbound tunnel topology, Kubescape operator in-cluster scheduling, and Datadog Cluster Agent's local cluster API cache — adapted to KubeHunt's deterministic read-only model.

### 6.1 Topology

```
Customer VPC / Private Cluster                       KubeHunt Hub (public or peered)
+-------------------------------+                   +-----------------------------+
| kubehunt-relay Deployment     |  outbound HTTPS   | Relay Ingress (/relay/v1)   |
| (2 replicas, leader lease?    |  TCP 443, mTLS +  | -> authenticates relay      |
| NO — active/standby single    |  per-relay bearer | -> rate limits & verifies   |
| active via Lease in its own   |  registration ID  |    chunk signatures/hashes  |
| namespace)                    |------------------>| -> reassembles Snapshot     |
|  - reads K8s API (ClusterRole |  compressed chunks| -> runs app.Scanner on      |
|    = exact 19 kinds + get SA) |  (zstd/gzip)      |    received ClusterState    |
|  - reads Cloud API via        |                   |    (no outbound calls to   |
|    IRSA/GKE WI/Azure WI       |                   |    customer cluster needed)|
+-------------------------------+                   +-----------------------------+
```

### 6.2 Non-negotiable relay security rules

1. **Authentication of hub to relay (reverse direction):** the relay initiates the session. All messages flow over that outbound connection (long-poll or HTTP/2 stream of work orders). KubeHunt hub never needs inbound network access to the customer VPC.
2. **Allowlisted work orders only:** hub can send a relay exactly three command types: `CollectInventory(scope)` (the 19 read-only kinds with optional namespace filter), `CollectCloud(cloudScope)` (predefined cloud API read methods on an allowlist), and `Ping` (health). Hub cannot send arbitrary URLs, arbitrary Kubernetes resource paths, kubeconfig text, or shell commands to a relay. Enforce this with typed protobuf/JSON message structs — **no generic HTTP reverse proxy endpoint to kube-apiserver** (generic proxying would let a stolen hub credential read Secrets, hit `nodes/proxy`, or bypass `readOnlyTransport`).
3. **Local enforcement on relay:** relay uses the same `readOnlyTransport` wrapper for its K8s client and the same read-only cloud client allowlist.
4. **Payload integrity & size:** every relay upload chunk carries `scan_job_id`, `sequence`, `sha256` of payload, total chunk count, max uncompressed body 32 MiB per message, max total uncompressed snapshot 512 MiB per cluster (larger clusters must raise chunk count, never exceed cap silently — fail with explicit resource-limit error rather than OOM the hub). Relay compresses with `zstd` (pure Go `github.com/klauspost/compress/zstd` — already an indirect dependency in `go.mod` via `klauspost/compress`!).
5. **Lease & leader election:** relay uses a `coordination.k8s.io/v1` `Lease` named `kubehunt-relay` in the relay's install namespace (gives RBAC `create, get, update, patch` on `leases` **restricted with `resourceNames: ["kubehunt-relay"]` where K8s allows, or documented exact lease resource** — note `create` on `leases` cannot be restricted by `resourceNames` in K8s RBAC, so scope the Role to the dedicated relay namespace only, e.g. `kubehunt-system`, never a `RoleBinding` in customer app namespaces). Only 1 active relay polls at a time; standby takes over in <=30s.
6. **TLS pinning / CA verification:** relay verifies hub TLS certificate against system roots plus optional pinned CA fingerprint configured at install. Never `InsecureSkipVerify`.
7. **Credential scope on relay:** in-cluster SA for K8s API (RBAC ClusterRole `kubehunt-readonly` from `03`) and pod-level cloud identity via IRSA / GKE Workload Identity / Entra Workload Identity (no cloud keys in Kubernetes Secrets).

---

## 7. Azure Arc Cluster Connect constraints (why Relay M4 is preferred over Arc proxy)

Verified against Microsoft Learn `cluster-connect` documentation (fetched 2026-12-28):

- Standard `az connectedk8s proxy` **blocks the current shell process** and opens a local proxy listener; it requires spawning `az` subprocesses per cluster and maintaining local ports. In a server scanning dozens of clusters, spawning persistent `az connectedk8s proxy` child processes is fragile (zombie ports on crash, session expiry, process supervision) and violates KubeHunt's no-subprocess auth preference.
- Microsoft documents a hard limitation: **service principal sign-in with an Entra ID group membership overage (>200 groups) fails** (`Overage claim ... for SPN is currently not supported`).
- Cluster Connect tokens must be refreshed periodically and mapped to either Entra ID subjects via `ClusterRoleBinding` or long-lived static ServiceAccount token Secrets (the latter being poor security practice that KubeHunt itself flags).

**Standard decision:** Support Arc-connected clusters in Phase 1–2 by treating them as ordinary HTTPS-reachable Kubernetes clusters if directly reachable (M1/M2), or via M4 `kubehunt relay` installed in the Arc-connected cluster (Phase 3 — platform-agnostic). Native Arc Relay integration (`az connectedk8s proxy` subprocess lifecycle) is **out of scope by default** and only considered if a customer explicitly requests a managed Arc bridge; if ever built, it must use an isolated per-cluster localhost listener on `127.0.0.1` (never `0.0.0.0`) with `exec.CommandContext` and process-group cleanup on shutdown. Document these reasons in onboarding UX when a user asks about Arc.

---

## 8. Concurrency, fairness, and API-server protection

Cloud clusters have large object counts (50k+ Pods on EKS/GKE production clusters) and K8s API servers have APF (API Priority and Fairness) limits.

1. **Per-cluster serialization:** `clusterTarget.begin` already returns `schedule.ErrBusy` if a scan is in progress on that `clusterTarget`. For cloud scans, all cloud scans targeting the same `CloudCluster` must share the same serialization lock (`CloudCluster.ID`) so a scheduled cloud scan and a manual "Scan now" never scan the same cluster simultaneously. Manual trigger on a busy cluster returns HTTP `409 Conflict` (matching `schedule.ErrBusy` mapping in `web`) with `"A scan for this cluster is already running"`.
2. **Collector page sizes:** existing `collectors/cluster.go` lists with `metav1.ListOptions` pagination (verify `Limit` setting in collector — keep pagination enabled; recommended page size `limit=500`–`1000` objects per `GET` to bound kube-apiserver memory & network spikes; never unbounded `Limit=0` on huge clusters — check collector's current `options` value and standardize a constant `ListPageSize = 500` shared by cloud collectors for cloud APIs).
3. **Cross-cluster scan concurrency caps:** global semaphore of `maxConcurrentClusterScans` (default **4**, configurable in `--config` / server settings, minimum 1, max 32) plus per-cloud-account cap (default **2** concurrent clusters per `CloudAccount` in a given AWS region to avoid `DescribeSecurityGroups` / `List` throttling — AWS EKS `DescribeCluster` and EC2 `Describe*` have per-account rate limits, and GCP GKE `ClusterManager` API has per-project quotas).
4. **Cluster-state memory bound:** `domain.ClusterState` holds all objects in memory. Cap a single cluster's collected Pod count safety valve at a documented soft warning threshold (e.g., 50,000 Pods) — do not truncate silently (truncation would turn real resources into "absent" and falsely resolve their findings!). Either complete collection (memory budget documented per deployment) or record a `CollectionGap` with `Reason: "exceeded configured collection budget"`. Never drop half the Pods and still compute complete posture.

---

## 9. References

Primary sources cited for connection & transport design (full vendor citations in `02` and `10`):

- AWS EKS access entries & authentication modes (`API`, `API_AND_CONFIG_MAP`, `CONFIG_MAP`; irreversibility once enabled): https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html
- AWS EKS `aws eks get-token` token format `k8s-aws-v1.`, `x-amz-eks-cluster-name` header, 60s presign URL expiry, ~15 min token lifetime, `GetCallerIdentity` no-permission semantics, NTP clock skew: https://docs.aws.amazon.com/eks/latest/userguide/cluster-authentication.html and https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html
- AWS EKS access policy permissions (`AmazonEKSViewPolicy` omits RBAC `roles`/`rolebindings`; `AmazonEKSAdminViewPolicy` grants `get,list,watch` on `*` including Secrets): https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.html
- Google Cloud GKE API server authentication & DNS-based endpoints (`container.clusters.connect`, GKE 1.38+ DNS endpoint default, `gke-gcloud-auth-plugin`): https://docs.cloud.google.com/kubernetes-engine/docs/how-to/api-server-authentication
- Microsoft Learn AKS cluster authorization (Kubernetes RBAC vs Microsoft Entra ID authorization, `dataActions` under `Microsoft.ContainerService/managedClusters/`): https://learn.microsoft.com/en-us/azure/aks/concepts-cluster-authorization and https://learn.microsoft.com/en-us/azure/aks/entra-id-authorization
- Microsoft Learn AKS Workload Identity (`oidcIssuerProfile`, federated identity credentials audience `api://AzureADTokenExchange`, SA annotation `azure.workload.identity/client-id`, label `azure.workload.identity/use: "true"`): https://learn.microsoft.com/en-us/azure/aks/workload-identity-deploy-cluster
- Microsoft Learn Azure Arc `cluster connect` (`az connectedk8s proxy`, roles `Azure Arc Kubernetes Reader` and `Azure Arc Enabled Kubernetes Cluster User Role`, >200 group SPN limitation): https://learn.microsoft.com/en-us/azure/azure-arc/kubernetes/cluster-connect
- GKE `projects.locations.clusters.list` with `parent = projects/*/locations/*` (`locations/-` wildcard matching all zones and regions, `missing_zones` partial-result warning, `container.clusters.list` permission, `SERVICE_DISABLED` quota-project pitfall): https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters/list
