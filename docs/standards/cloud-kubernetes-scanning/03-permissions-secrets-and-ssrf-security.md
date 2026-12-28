# 03 — Kubernetes RBAC, Credential Storage, and SSRF Security Standard

**Normative scope:** The exact Kubernetes RBAC permissions KubeHunt requests on customer clusters; permissions explicitly forbidden; how cloud credentials and kubeconfigs are stored and protected at rest and in memory; SSRF and local-file-read defenses on user-supplied endpoints/references; and KubeHunt's own user-facing RBAC for cloud features.

---

## 1. Kubernetes RBAC on customer clusters

### 1.1 Verified collector permission footprint (`b010c15`)

Inspection of `internal/kube/collectors/cluster.go` shows calls to **19 resource types**, all `List` (plus `Get` on namespaces for single-namespace scope) — **zero `Watch` calls, zero `Secrets` calls, zero `ConfigMaps` calls, zero `Nodes` calls**:

| API group | Resources | Verbs KubeHunt actually uses |
| --- | --- | --- |
| `""` (core/v1) | `namespaces`, `pods`, `services`, `serviceaccounts` | `get`, `list` |
| `apps` | `deployments`, `statefulsets`, `daemonsets`, `replicasets` | `get`, `list` |
| `batch` | `jobs`, `cronjobs` | `get`, `list` |
| `networking.k8s.io` | `ingresses`, `networkpolicies` | `get`, `list` |
| `rbac.authorization.k8s.io` | `roles`, `clusterroles`, `rolebindings`, `clusterrolebindings` | `get`, `list` |
| `admissionregistration.k8s.io` | `validatingadmissionpolicies`, `validatingadmissionpolicybindings`, `validatingwebhookconfigurations` | `get`, `list` |

Plus client-go discovery calls (`ServerVersion()` -> `GET /version`, and `DiscoveryInterface` server groups/resources discovery) which Kubernetes's built-in `system:discovery` ClusterRole normally grants to `system:authenticated`.

### 1.2 Canonical `kubehunt-readonly` ClusterRole (default install)

Use this exact manifest in onboarding copy blocks, Helm/Terraform snippets, and `kubehunt install-rbac --print` helper:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: kubehunt-system
  labels:
    app.kubernetes.io/name: kubehunt
---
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
---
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
  # Prefer an EKS access-entry kubernetesGroups / OIDC group / Entra group object ID.
  # Subject groups below are examples — wizard fills the exact group or principal.
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: kubehunt:readers
```

Non-resource URL access: on hardened clusters that restrict `system:discovery`, add a separate optional rule only if preflight reports `/version` or `/apis` forbidden:
```yaml
  - nonResourceURLs: ["/version", "/healthz", "/livez", "/readyz", "/openapi/v2"]
    verbs: ["get"]
```
Never put `nonResourceURLs: ["*"]`.

### 1.3 RBAC rules explicitly FORBIDDEN in default onboarding

| Permission | Why forbidden | KubeHunt code fact backing it |
| --- | --- | --- |
| `secrets` (`get`, `list`, `watch`) | Secret contents contain passwords, tokens, and TLS keys. Cluster-wide `secrets` read is functionally credential theft capability for a scanner. | K03 inspects Secret **references** on pods/containers (`secretKeyRef`, `envFrom`, volumes); `domain.ClusterState` has no `Secrets` field. KubeHunt never calls `Secrets().List()`. Cloud native `AmazonEKSViewPolicy` and Azure `RBAC Reader` both omit Secrets — matching KubeHunt's minimal posture, which is why `04` compensates for their missing RBAC `roles`. |
| `configmaps` (`list` / `watch` cluster-wide) | ConfigMaps routinely hold environment config, internal endpoints, and occasionally tokens/passwords. `aws-auth` role mappings can be checked via cloud API `DescribeCluster.accessConfig` instead. | `ClusterState` has no `ConfigMaps` field. Exception: if a customer opts into the deep `aws-auth` consistency check, grant **`get` (not `list`) on single named `configmaps` `aws-auth` in namespace `kube-system` only** using `resourceNames: ["aws-auth"]` (`Role` in `kube-system`). Kubernetes RBAC enforces `resourceNames` on `get`; unfiltered `list` remains denied by design. |
| `nodes/proxy`, `pods/proxy` | `nodes/proxy` lets a caller proxy arbitrary requests to the kubelet HTTPS server (read logs, run kubelet subresource operations depending on kubelet authz — effectively host-level access). | `client.go` `dangerousReadPath` explicitly rejects `nodes/proxy` and `pods/proxy`. Node CIS checks never use kubelet proxy. |
| `pods/exec`, `pods/attach`, `pods/portforward` | Interactive command execution or port forwarding into workloads. | Blocked by `readOnlyTransport` (`HTTP GET` to `/pods/x/exec` is rejected!). Even if RBAC grants them, KubeHunt transport blocks them. |
| `serviceaccounts/token` (TokenRequest) | Minting tokens for arbitrary ServiceAccounts (privilege escalation to other workloads). | Blocked by `client.go` `dangerousReadPath`. |
| Verbs `create`, `update`, `patch`, `delete`, `deletecollection` | KubeHunt never mutates customer workloads or RBAC during scans. (Admission webhook dry-run test mutations are also POSTs — not allowed.) | Blocked by `readOnlyTransport` (`GET`/`HEAD` only). |
| Verbs `impersonate`, `bind`, `escalate` | Classic RBAC escalation primitives. | Never needed for read-only scanning. |
| `cluster-admin` / `AmazonEKSClusterAdminPolicy` / `AmazonEKSAdminViewPolicy` / `Azure Kubernetes Service RBAC Cluster Admin` | Broad write or Secret-reading access (AWS's `AmazonEKSAdminViewPolicy` explicitly includes Secrets in `*`/`*`). | UI never offers cluster-admin roles as an option. Preflight warns if the supplied identity *already has* `pods/exec` create or cluster-admin (informational security note: "Scanner credential is more privileged than required — consider switching to kubehunt-readonly"). |

### 1.4 Optional Phase 3 additions (separate opt-in manifest, never silently added)

1. **Nodes metadata (`""` `nodes` `get,list`):** used only if `listNodes` opt-in enabled to map Pod `spec.nodeName` -> `Node.spec.providerID` -> EC2 instance ID / GCE instance / Azure VM resource ID for node-image/SG cross-correlation. Without it, nodegroup-level rules still work from cloud APIs; per-node rules that need `providerID` report `not_assessed` with reason `"nodes list not granted (optional kubehunt-node-reader ClusterRole)"`.
2. **Phase 3 relay leader-election Role** (`coordination.k8s.io` `leases` in namespace `kubehunt-system` only — verbs `get, create, update, patch, watch` on `leases` inside a namespaced `Role`, NOT a `ClusterRole`).

### 1.5 Preflight probes MUST use real `GET` requests, never `SelfSubjectAccessReview`

Kubernetes standard preflight (`kubectl auth can-i`) creates a `SelfSubjectAccessReview` via `POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews`. **`readOnlyTransport` rejects all non-`GET`/`HEAD` requests.**

Therefore cloud preflight must probe with actual GET requests (`limit=1` to minimize data transfer and payload size — server slices page):

| Probe (HTTP `GET`) | Resource kind checked | Meaning of response |
| --- | --- | --- |
| `/version` | API server version & reachability | `200` -> version string (`major.minor` from response `gitVersion`); `401` -> token rejected/expired; `403` -> network/DNS front-end IAM rejection (e.g. GKE missing `container.clusters.connect` returns 403 before/at API!) |
| `/api/v1/namespaces?limit=1` | `Namespaces` list | `200` -> OK; `403` -> RBAC missing namespaces list |
| `/api/v1/namespaces/<probeNS>/pods?limit=1` (when namespace scope set, else `/api/v1/pods?limit=1`) | `Pods` list | `200` OK; `403` missing pods list |
| `/apis/apps/v1/deployments?limit=1`, `/apis/apps/v1/daemonsets?limit=1`, `/apis/apps/v1/statefulsets?limit=1`, `/apis/apps/v1/replicasets?limit=1` | Workload templates | `200` OK; `403` missing; `404` only if whole API group absent (never expected on K8s 1.35) |
| `/apis/batch/v1/jobs?limit=1`, `/apis/batch/v1/cronjobs?limit=1` | Jobs / CronJobs | Same mapping |
| `/api/v1/services?limit=1`, `/api/v1/serviceaccounts?limit=1` | Services / ServiceAccounts | Same mapping |
| `/apis/networking.k8s.io/v1/ingresses?limit=1`, `/apis/networking.k8s.io/v1/networkpolicies?limit=1` | Ingress / NetworkPolicy | Same mapping |
| `/apis/rbac.authorization.k8s.io/v1/roles?limit=1`, `/clusterroles?limit=1`, `/rolebindings?limit=1`, `/clusterrolebindings?limit=1` | RBAC roles & bindings | **Expected to 403 under AWS `AmazonEKSViewPolicy` or Azure `RBAC Reader`** -> surface prominently: `"K02 Effective RBAC analysis will be partial"` with exact fix link. |
| `/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies?limit=1`, `/validatingadmissionpolicybindings?limit=1`, `/validatingwebhookconfigurations?limit=1` | Admission policy resources | `404` on very old clusters (<1.30 for VAP) -> maps to `KindValidatingAdmissionPolicies` collection gap / not assessed on unsupported Kubernetes version (`NotApplicable` vs `NotAssessed` — distinguish by minor version >=1.30 where feature is GA!). |

Do not log probe response bodies (could contain 1 pod object spec — no secrets, but avoid storing pod payloads in logs). Only record HTTP status code and capability verdict.

---

## 2. Cloud credentials and secrets at rest

### 2.1 Rule: reference-first storage

Follow KubeHunt's existing convention (`connect.Config.Secret` and `readSecret` in `internal/cli/serve.go`): configuration stored in SQLite contains **references**, never raw secret values:

- `env:KUBEHUNT_AWS_PROD_SECRET` -> read from process environment (`os.Getenv`).
- `file:/etc/kubehunt/secrets/aws-prod-role` -> read from file **inside an allowed secrets directory** (§2.3).
- UI examples in `connections.html` (`secretField` using `env:KUBEHUNT_*` or `file:...` reference strings) confirm this is the product's established pattern — reuse the same `secretField` partial/template for cloud credential fields.

Supported secret reference fields per provider (`SecretRefs` struct — JSON column `secret_refs`, never containing raw keys):
- AWS: `roleArn` (plain ARN, not secret), `externalId` (`env:`/`file:` ref or literal string — stored encrypted if literal), `accessKeyId` (plain identifier), `secretAccessKey` (`env:`/`file:` ref, or encrypted secret record), `sessionToken` (`env:`/`file:` ref, or encrypted secret record).
- GCP: `serviceAccountKeyJson` (never a file path arbitrary read — store as encrypted blob in `cloud_secrets` if uploaded, or `file:` ref inside secrets dir), `impersonateServiceAccount` (plain email string — not secret), `workloadIdentityAudience` (plain string — not secret).
- Azure: `clientId` (plain GUID — not secret), `tenantId` (plain GUID — not secret), `clientSecret` (`env:`/`file:` ref or encrypted blob), `certificatePath` + `certificatePassword` (ref inside secrets dir; never private key material in plain `config`).

### 2.2 Envelope encryption for web-uploaded secrets (`cloud_secrets` table)

When an administrator pastes a client secret, external ID, or GCP service-account JSON into the browser wizard instead of providing an `env:`/`file:` reference, store it in `cloud_secrets` using envelope encryption:

1. **Modes (configured by admin on server startup via serve flags, never via API):**
   - `--secrets-kms-key arn:aws:kms:<region>:<acct>:key/<id>` -> KEK lives in AWS KMS. Use `kms:Encrypt` (or `GenerateDataKey`) with `EncryptionContext` = `{"kubehunt:cloud_account_id": "<id>"}` bound to the row so a ciphertext stolen from one row cannot be swapped onto another row undetected (authenticated context). KMS `Decrypt` passes the same `EncryptionContext`. Hub's own instance IAM policy must allow `kms:Encrypt`, `kms:Decrypt` on that one key ARN (separate from the read-only scanner policy in `02`).
   - `--secrets-key env:KUBEHUNT_MASTER_KEY` or `file:/var/lib/kubehunt/secrets-master.key` -> local 32-byte AES-256 key supplied via env or file. File must be mode `0600` (or `0400`); on Linux/macOS startup stat check: if `mode.Perm()&0o077 != 0`, **fail closed on startup** with clear error `"secrets key file must have 0600 permissions"`. Windows ACLs: verify file is not readable by `Everyone`/`Users` where practical; recommend env var or DPAPI wrapper if file perms can't be verified.
2. **Crypto parameters:**
   - AEAD: AES-256-GCM (`crypto/aes`, `crypto/cipher` stdlib — already available, no third-party crypto).
   - Per-record DEK: 32 bytes from `crypto/rand`, wrapped by KEK (for local KEK: wrap DEK using AES-256-GCM under local master key with random 12-byte nonce; for KMS: KMS envelope).
   - Sealed payload layout: `1 || nonce(12) || AES_GCM_Seal(DEK, plaintext, aad=cloud_account_id||secret_kind)` — store `nonce` with ciphertext in `ciphertext BLOB` and wrapped DEK in `wrapped_dek BLOB`. `AAD` binds ciphertext to specific `cloud_account_id` and field name (e.g. `"azure.clientSecret"` vs `"azure"` swapped to `"gcp.serviceAccountKeyJson"` fails authentication tag).
   - Key rotation: support `key_version` column; on rotate, decrypt with old key in memory and re-wrap under new key version in one transaction (`store.Write`).
3. **When neither KMS key nor master key is configured:**
   - Web UI secret inputs for raw secret material are **disabled** with message: *"To store credentials in KubeHunt, configure --secrets-kms-key or --secrets-key on the server. Alternatively, reference an environment variable (env:NAME) or a file in the secrets directory (file:name)."*
   - `env:` and `file:` references still work fully (they keep secrets out of SQLite entirely).
4. **Secret hygiene rules:**
   - Never include secret fields in JSON API responses — `GET /api/v1/cloud-accounts` returns `credentials: {configured: true, source: "env", refHint: "KUBEHUNT_..._SECRET" (or masked last 4 only for non-secret IDs like clientId/roleArn), secretVersion: 3}`. Never return `hasSecret` combined with any portion of `clientSecret` or external ID.
   - Never include secret values in audit event `store.Changes` diffs — redact fields via explicit allowlist of non-secret fields serialized into audit `Changes`.
   - Never write `Secret` values into logs, `slog` attrs, `fmt.Errorf` (`%w` wrap SDK errors — AWS `smithy` / Azure `*azcore.ResponseError` / GCP `googleapi.Error` error strings **can occasionally include request parameters or endpoints**, e.g. query strings on presigned URLs if error comes from STS `GetCallerIdentity` HTTP response error body — AWS STS error XML body includes `<Message>` and `<RequestId>`, not your secret key, but presigned URL strings embedded in an `url.Error` from HTTP transport WILL contain `X-Amz-Signature=`!). **Mandatory rule:** strip query strings from all URLs before formatting transport errors (`func sanitizeURLError(err error) string` using `errors.As(err, &urlErr)` -> rebuild URL with `RawQuery=""` and `Fragment=""`). Add unit tests asserting presigned URLs and bearer tokens never appear in error strings.
   - Memory zeroing: best-effort `clear(buf)` on decrypted plaintext byte slices after marshaling into credential struct (Go strings are immutable; use `[]byte` during decrypt/marshal of SA JSON/client secret where practical, then clear). Document limits honestly in code comments.

### 2.3 Local file inclusion prevention on `file:` references

Existing `readSecret` in `internal/cli/serve.go` opens the path after `file:` directly (`os.Open(name)`). For cloud credential references in `serve` (where a user with `Administer` could otherwise read arbitrary server files and exfiltrate them by triggering a connection whose error echoes file content, or by pointing a `file:` token at `/var/lib/kubehunt/secrets-master.key`), enforce sandboxing:

- `file:NAME` for cloud credentials resolves **relative to the configured secrets directory** (new flag `--cloud-secrets-dir` defaulting to the existing `--notify-secrets` directory or a dedicated subdirectory under data dir, e.g. `/var/lib/kubehunt/secrets` with `0700` perms).
- Reject absolute paths (`filepath.IsAbs`), Windows drive/UNC paths (`C:\`, `\\server`), and traversal after cleaning: resolve `target := filepath.Join(root, name)`, then verify `strings.HasPrefix(cleanTarget, cleanRoot + string(os.PathSeparator))`. Use `filepath.EvalSymlinks` on both root and target (target must exist) and re-check prefix **after** symlink resolution so a symlink inside secrets dir pointing to `/etc/passwd` is rejected.
- Open file and `Stat`: must be a regular file (reject devices, pipes/FIFOs — opening a FIFO would block scanner or read unlimited stream), size must be `< 1 MiB`, read with `io.LimitReader(file, 1<<20)`. Trim only a single trailing newline (`\r\n` or `\n`) for token files (common convention); preserve exact bytes for JSON blobs after `bytes.TrimSpace` parse validation.
- Error messages on file open failure say only `"secret file is not readable inside the configured secrets directory"` — never echo the requested path or any partial file content back to the HTTP client (include full details only in server-side `slog` with path redacted).

---

## 3. SSRF & endpoint spoofing defenses

A cloud scanner receives cluster API server URLs and cloud endpoints from config/API and makes privileged outbound requests with credentials. An attacker able to influence `server` URL could point KubeHunt at their own HTTPS server to harvest bearer tokens (credential theft via endpoint spoofing) or at internal link-local/private services (SSRF).

### 3.1 Non-bypassable endpoint binding

1. `validateClusterTransport` (`client.go`) is never modified to allow `http://` or `insecure-skip-tls-verify` — existing rule stays absolute.
2. When `ScanOptions.Cloud != nil` (cloud-managed target), `DefaultProvider.Connect` **must** compare the configured endpoint URL host against the endpoint reported by the authoritative cloud API for `CloudAccess.ClusterID`:
   - EKS: `cluster.endpoint` from `eks:DescribeCluster` (host equality, case-insensitive; EKS endpoints are `https://<hash>.<region>.eks.amazonaws.com` — exact host match required).
   - GKE: `cluster.endpoint` (IP or hostname) for IP-based endpoint; for DNS-based endpoint `cluster.dnsEndpoint`? GKE `Cluster` REST field for DNS-based endpoint is `dnsEndpoint` (`https://gke-....<location>.gkoud...` / `gke-....<uuid>.<region>.c.gke.goog` — read field directly from `cluster` JSON/struct at implementation time: check exact Go field name `DNSIP`? Verify on pinned `google.golang.org/api/container/v1` `Cluster` struct — GKE added `dnsEndpoint` string field in v1). Exact host match required against either `endpoint` (IP) or `dnsEndpoint` host. Never trust a user-supplied arbitrary hostname over the cloud-reported endpoint.
   - AKS: ARM `properties.fqdn` / `properties.privateFQDN` or `properties.fqdnSubdomain` — exact match to ARM-reported FQDN.
   - Relay / imported snapshot mode: no direct hub-to-K8s URL dial at all — data arrives over relay channel, so endpoint spoofing of hub connection does not apply (relay authenticates hub separately, `01` §6).
3. **Self-managed Kubernetes on cloud VMs (non-managed-service cluster — e.g., k3s/kubeadm on EC2/GCE/Azure VM):** cloud APIs do not return an EKS/GKE/AKS endpoint URL. Here:
   - Resolve `server` URL hostname with `net.Resolver` and reject link-local IP ranges (`169.254.0.0/16`, `fe80::/10`, IPv6 metadata `fd00:ec2::254/128`) **always**. Also reject loopback (`127.0.0.0/8`, `::1`) unless admin explicitly configured loopback kubeconfig on the server (local dev).
   - For private IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, IPv6 ULA `fc00::/7`): allow only when an `AllowPrivateCIDRs` allowlist on the `CloudAccount` (or server config) matches the resolved IP — and re-check resolved IPs at TCP dial time via a custom `DialContext` hook (prevents **DNS rebinding** TOCTOU where domain resolves to public IP at preflight and `169.254.169.254` at scan time!). Implement `DialContext` guard wrapping `net.Dialer` on `restConfig.Dial` (client-go `rest.Config.Dial` field supports custom dialer function — verify field signature `func(ctx context.Context, network, address string) (net.Conn, error)` and set `net.SplitHostPort` + `net.ParseIP` check after resolution inside dial wrapper — standard robust SSRF pattern).
   - Apply the same dial-time IP guard to **every** cloud SDK HTTP client `Transport` and cloud identity metadata calls (never allow cloud SDK calls to reach non-cloud link-local addresses — cloud SDKs use well-known AWS/GCP/Azure endpoints; user-configured endpoint overrides for testing only via local CLI env flags never exposed in API/DB config).
4. **TLS Server Name / certificate validation:** when dialing IP-based EKS/GKE endpoints (where `server` is `https://1.2.3.4:443` but cert SAN includes IP or `kube-apiserver`), keep Go's standard `x509` verification with `ServerName` default from URL host (EKS IP endpoints have IP SANs; GKE IP endpoints include IP SAN; do NOT set `InsecureSkipVerify` or custom `VerifyPeerCertificate` callback — custom callback in client-go is used by `ExecCredential` sometimes, leave nil so default TLS verification runs).
5. **Timeouts & redirect safety:** Go's default `http.Client` follows up to 10 redirects. Redirects are handled by `http.Client`, and client-go `rest.TransportFor` creates `http.Client` internally — so enforce redirect rejection inside `WrapTransport` (an outer wrapper wrapping `readOnlyTransport`'s result): when the inner round trip returns a `3xx` status response (`300–399`), close the response body and **return `nil, error`** (when `RoundTrip` returns an error rather than a response, `http.Client` does NOT follow redirects). Error text must state status code and sanitized location host only (never full `Location` URL query string which could carry tokens). Add unit test with `httptest.NewTLSServer` returning 302 to attacker server asserting second server receives **zero** requests and bearer token never sent.
6. **Kubeconfig `proxy-url` (HTTP proxy credential theft) block:** kubeconfig `clusters[].cluster.proxy-url` sets `rest.Config.Proxy` in client-go and routes **every API server request including `Authorization: Bearer` tokens** through the specified HTTP proxy. For any kubeconfig processed by KubeHunt server (`serve`, uploaded kubeconfig preflight, or cloud-generated kubeconfig), explicitly reject non-empty `cluster.ProxyURL` (`rawConfig.Clusters[contextName].ProxyURL != ""` -> error `"kubeconfig cluster proxy-url is not allowed (could route cluster credentials through an external proxy)"`), and ensure `restConfig.Proxy` is nil on cloud `Connect`. Add test with kubeconfig containing `proxy-url: http://127.0.0.1:1` asserting Connect fails before any dial.
7. **`exec` credential binary allowlist when `--allow-exec-credential` is enabled:** `AllowExecCredential: true` tells client-go to execute whatever `user.exec.command` string is in the kubeconfig — arbitrary local code execution (`exec.command: /bin/sh`, `args: ["-c", "..."]`) if an attacker can submit a kubeconfig. Even on the CLI admin path, add an explicit **binary basename allowlist** checked against `authInfo.Exec.Command` (resolved `filepath.Base`):
   - Allowed basenames only: `aws`, `gke-gcloud-auth-plugin`, `kubelogin` (and on Windows `.exe` equivalents — compare lowercased base stripping `.exe`: `aws`, `gke-gcloud-auth-plugin`, `kubelogin`).
   - Additionally reject `exec` entries with unexpected flags (`args` must match expected subcommands: `aws` -> first arg `eks` second `get-token`; `kubelogin` -> first arg `get-token`; `gke-gcloud-auth-plugin` -> allow `--use_application_default_credentials` / `--disable_automatic_print` flags — reject shell metacharacters irrelevant since `exec.Command` doesn't use a shell, but reject `exec.env` entries trying to override `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `AWS_ENDPOINT_URL` (endpoint hijack!), `KUBECONFIG`, `HOME` — allow only benign env keys like `AWS_PROFILE`, `AWS_DEFAULT_REGION`, `AWS_REGION` (`AWS_CONFIG_FILE`? Restrict `AWS_CONFIG_FILE` to absolute path inside allowed config dir or disallow to keep simple — disallow overriding `AWS_ENDPOINT_URL` and dynamic linker variables is mandatory because `AWS_ENDPOINT_URL_STS` could redirect STS token signing calls to an attacker endpoint!). Also client-go `AuthProvider` (legacy non-exec auth providers) remains rejected by `client.go` as today.
   - Add unit tests: `exec.command = "/bin/sh"` rejected even with `AllowExecCredential: true`; `exec.command = "aws"` with `args = ["eks", "get-token", ...]` allowed; `exec.env` containing `LD_PRELOAD` or `AWS_ENDPOINT_URL` rejected.

---

## 4. KubeHunt's own RBAC and audit rules for cloud features

### 4.1 Route permissions (using existing `internal/auth` permissions)

From `internal/auth/auth.go`:
- `rolePermissions`: `viewer: {View}`, `analyst: {View, Scan, Triage, Report}`, `admin: Grantable`.
- `wide = {Scan, Configure, Administer, Audit, Ingest}` — scoped bindings (team or namespace-scoped bindings via `binding.Scoped()`) never receive `wide` permissions.

| Action | Route / API v1 | Permission | Audit `action` string | Notes |
| --- | --- | --- | --- | --- |
| List/view cloud accounts (masked), cloud clusters, cloud findings, cloud posture & graphs | `GET /clouds`, `GET /clouds/...`, `GET /api/v1/cloud-...` | `auth.View` | — | Scoped `View` users only see resources in their scope (§4.2). |
| Create/edit cloud account settings (non-secret fields: display name, region list, scope filters, namespace filters) | `POST /clouds/accounts`, `POST /clouds/accounts/{id}` (or REST `PUT`) | `auth.Administer` | `cloud_account.create` / `cloud_account.update` | Use `Administer` for cloud account CRUD (matches `framework.create` / `framework.update` using `auth.Administer`). |
| Set/rotate/delete stored cloud secrets (raw secret writes, clearing a stored secret) | `POST /clouds/accounts/{id}/credentials` | `auth.Administer` | `cloud_account.credential_update` (never diff secret values in `Changes`) | Requires CSRF token on browser form. Writes via `tx.Audit` + `tx.Update...` in same transaction (like `clusterTarget.begin`). |
| Run preflight / test connection | `POST /clouds/accounts/{id}/test` (and `/cloud-clusters/{id}/preflight`) | `auth.Administer` for credentials-bearing account creation test; `auth.Configure` for re-testing an already saved account | `cloud_account.test` | `Configure` lets a delegated integration admin re-run tests without exposing stored secret material (test uses stored secret refs server-side — response never includes secret values). Rate limit: 1 in-flight test per account; token bucket 6/min per user/IP via `internal/web/limiter.go`. |
| Trigger scan on an existing configured cloud cluster | `POST /clouds/{id}/scan` and `POST /api/v1/cloud-clusters/{id}/scan` | `auth.Scan` (unscoped — `Scan` is already in `wide`, so team-scoped users cannot trigger cross-namespace scans) | `scan.start` | Reuse `scan.start` so existing audit/SIEM consumers see all scan starts uniformly (`web.Cluster` uses `scan.start` — verified in `api.go` `{http.MethodPost, "scans", auth.Scan, "scan.start", ...}`). |
| Delete cloud account (type name to confirm, like outbound connections) | `POST /clouds/accounts/{id}/delete` and `DELETE /api/v1/cloud-accounts/{id}` | `auth.Administer` | `cloud_account.delete` | Decide and document data retention behavior on delete: **keep** historical findings & scan history marked against removed cloud account by name snapshot, or cascade? Standard: detach (`cloud_account_id` nullable with `ON DELETE SET NULL` on `cloud_clusters`, keeping scan history and findings intact — deleting an integration must never erase compliance evidence of past scans without an explicit separate "purge history" action). |
| Scheduled background cloud scans | server scheduler | system actor (`store.Actor{Name: "scheduler", ...}` — check `store.Actor` fields and how `clusterTarget` scheduled scans record `Actor`) | `scan.start` (`trigger: "schedule"`) | Uses stored `secretRef`/encrypted secret server-side. Never blocks on KMS failure silently — marks `ScanFailed` with clear error. |

### 4.2 Data visibility for scoped users (preventing cross-team leakage)

KubeHunt supports `role_bindings` scoped by namespace or team (`binding.Scoped()`). Cloud control-plane findings (IAM role trust policies, VPC security group rules, cluster endpoint exposure) have `Resource.Namespace == ""` or non-workload `Kind` and describe cluster-wide infrastructure:

- **Rule:** users whose bindings are **namespace-scoped only** (without an unscoped `View` or team binding covering cluster scope) do **not** see cluster-wide cloud infrastructure findings or IAM trust graphs in list/detail/graph APIs — only namespace-scoped workload findings within their namespaces.
- Check existing scope helper on `visit` (`visit.known`, `visit.selectCluster`, `visit.needsEverything()` in `api_compliance.go` — reuse `visit.needsEverything()` for all-account fleet heatmaps that aggregate across scopes, returning `403` or filtered subset with explicit `"scoped view"` indicator — follow whatever pattern `compliance`/`catalog` pages use so behavior is uniform). When in doubt, filter to `visit`'s allowed cluster/namespace set (like `store.FindingQuery` scope conditions) rather than hiding UI links only.

### 4.3 CSRF, API clients, and session rules

- Browser state-changing routes use POST with `{{template "token" .Frame}}` (`csrf_token` hidden input, verified in `internal/web` CSRF middleware via `console.guard`). Every cloud form (including "Scan now" and "Test connection" buttons that POST!) must include `{{template "token" .Frame}}`.
- Programmatic clients use API keys (`/api/v1/...` — `visit.programs()` detects `apiPrefix`, `/metrics`, `mcpPath`) with `KeyScopes` restricted to minimum needed (`view` for reading cloud posture via API, `scan` for triggering scans, `administer` for managing cloud accounts via API — note `api_keys` can have scoped permissions; never give `administer` scope on general CI scanner API keys!). For preflight-triggered scans from CI, prefer `scan` permission.

---

## 5. Logging & SIEM redaction contract

- Add a package-level `redact` helper in `internal/cloud` (tested by `internal/cloud/redact_test.go` with secret canary strings): scrub known registered secret values (`map[string]struct{}` of active secret byte substrings length >= 6) from any error string before persistence into `scans.message` (`store.ScanFailed` message in `target.go` `EndScan(id, status, message)` is persisted in SQLite and displayed in Overview `"Last scan failed"` badge `title`!). **Persisted failure messages MUST pass through the redactor** because otherwise an SDK error containing a presigned URL or request body could write sensitive material into the database and onto the Overview page.
- Allowlist safe fields into `Evidence` for cloud rules: cloud resource IDs, ARNs, role names, region names, policy action wildcards (`"s3:*"` action strings from IAM policies are fine — policy JSON itself is non-secret configuration, but avoid dumping entire IAM trust `Condition` JSON if it contains sensitive IP allowlists? IP CIDRs are already shown in evidence in K05 — CIDRs and policy actions are normal config evidence). Never put full IAM policy document blobs into `Evidence.Value` — extract specific offending statements (`Effect`, `Action`, `Resource`, `Condition` keys) into concise evidence items (keeps fingerprint/`postureKey` `Field` sets stable — `04` §3).

---

## 6. Verification tests required (CI blockers)

1. `TestReadOnlyTransportBlocksCloudWriteAndSubresources` — existing coverage extended to verify `Cloud` `rest.Config` path goes through `configureREST` (send `POST` to `httptest` fake API server and assert rejected before network).
2. `TestNoRedirectLeakOnCloudTokenTransport` — TLS test server returning `302` to second test server; assert second server hit count == 0 and error returned.
3. `TestEndpointBindingRejectsTamperedServer` — `ScanOptions.Cloud` with `Endpoint` `https://real.eks.amazonaws.com` but kubeconfig/user field pointing to `https://evil.example` -> Connect returns error before sending token.
4. `TestSecretFileTraversalRejected` — cases `../master.key`, `/etc/passwd`, `C:\\Windows\\win.ini`, symlink out of dir, FIFO file; all fail with sanitized message.
5. `TestPresignedURLAndTokensNeverInErrors` — canary token `k8s-aws-v1.CANARY_SECRET_VALUE` and query `X-Amz-Signature=CANARY` appear nowhere in `err.Error()`, DB `scans` failure `message`, or `audit_events` rows.
6. `TestScopedViewerCannotSeeClusterIAMFindings` — user with namespace-only binding gets 403/filtered out for cluster-wide IAM findings and cross-cloud account summaries.
