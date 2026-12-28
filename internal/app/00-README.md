# Cloud Kubernetes Scanning — Implementation Standards & Vendor Research

**Product:** KubeHunt (`github.com/sametsenturka/kubehunt`)
**Baseline:** `origin/main` at commit `b010c15` (verified 2026-12-28)
**Scope:** Scanning customer Kubernetes environments on AWS (Amazon EKS and self-managed on EC2), Google Cloud (GKE Standard, GKE Autopilot, and self-managed on GCE), and Microsoft Azure (AKS Standard, AKS Automatic, and self-managed on Azure VMs / Arc-enabled clusters).
**Status:** Design and research baseline. Implementation has not started; see `pm/PM-EXECUTION-PROMPT.md` to begin implementation from this baseline.

---

## 1. Purpose of this directory

These files are the contract between product decisions and implementation. They exist so that multiple engineers or AI coding sessions can implement multi-cloud Kubernetes scanning in phases without drifting apart on security boundaries, schema names, rule IDs, UI routes, palettes, or icon sets.

Each file is normative for its topic. When a rule in these files conflicts with a vendor's habit, **KubeHunt's own non-negotiables win**:

1. **Determinism.** Whether a resource is vulnerable comes from Kubernetes objects, documented Kubernetes semantics, explicit graph relationships, and normalized cloud API state — never from an LLM or an anomaly score.
2. **Read-only access.** KubeHunt never mutates a customer's Kubernetes cluster or cloud account. At the Kubernetes transport layer this is enforced by `readOnlyTransport` (HTTP `GET` and `HEAD` only, plus explicit blocking of `pods/exec`, `pods/attach`, `pods/portforward`, `pods/proxy`, `nodes/proxy`, `services/proxy`, and `serviceaccounts/token` — `internal/kube/client/client.go`). Cloud API read-only behavior is enforced by least-privilege IAM policy documents plus a code-level allowlist of read operations.
3. **Unassessed is not a pass.** A category without findings is not a pass. Every report states what was evaluated, what was evaluated in part, and what was not assessed. External vendor findings can show failure, never prove a pass (`compliance.Control.Partial`).
4. **No secret values in reports.** KubeHunt inspects Secret references, never Secret `data`/`stringData` values. Credentials are never written to logs, audit payloads, error strings, SARIF, OCSF events, or URLs.

---

## 2. File map and reading order

### Part 1 — Implementation standards (backend, data, security, rules, integrations)

| File | Topic | Primary code packages governed |
| --- | --- | --- |
| `01-architecture-and-connection-models.md` | Agentless vs collector architectures, remote token transport, private cluster reachability, broker/relay design, network path selection | `internal/kube/client`, `internal/app`, new `internal/cloud/` |
| `02-cloud-auth-iam-and-discovery.md` | AWS EKS / GCP GKE / Azure AKS authentication, IAM least privilege, cloud cluster discovery, pagination, throttling, cross-account, identity fingerprints | new `internal/cloud/aws`, `internal/cloud/gcp`, `internal/cloud/azure` |
| `03-permissions-secrets-and-ssrf-security.md` | Exact Kubernetes ClusterRole manifests, forbidden RBAC permissions, credential storage & envelope encryption, SSRF defenses, KubeHunt auth permissions | `internal/kube/client`, `internal/auth`, `internal/store`, `internal/web` |
| `04-cloud-rules-and-compliance-standards.md` | Rule engine integration, capability-to-gap mapping, OWASP mapping, `postureKey` stability, EKS/GKE/AKS rule catalogs, CIS per-distro frameworks, external evidence | `internal/domain`, `internal/rules`, `internal/compliance` |
| `05-data-model-api-and-orchestration.md` | SQLite migration `0014`, tables & indexes, REST API v1 endpoints, CLI and `--config` YAML, preflight probes, orchestration, rate limits, partial-scan semantics, audit ingestion | `internal/store`, `internal/web`, `internal/cli`, `internal/schedule` |
| `06-remediation-export-and-siem-standards.md` | Remediation snippet standards (kubectl/CLI/Terraform), SARIF, OCSF 1.10, Splunk/Datadog/Elastic/Jira/ServiceNow/GitHub export via `internal/connect`, query fields | `internal/report`, `internal/connect`, `internal/query` |

### Part 2 — Deep vendor research (most heavily researched part)

| File | Coverage | Research basis |
| --- | --- | --- |
| `07-vendor-research-datadog-splunk.md` | Datadog Agent/Cluster Agent/CSM, Datadog Kubernetes Explorer, Splunk Observability K8s Navigator, OTel Collector vs HEC, Splunk Enterprise Security & SOAR, Dynatrace, New Relic | Primary docs, public Helm charts/RBAC, GitHub `splunk/security_content`, OCSF mapping |
| `08-vendor-research-cnapp-leaders.md` | Wiz, Prisma Cloud, Orca SideScanning, CrowdStrike Falcon Cloud Security & admission controller, Lacework/FortiCNAPP; Security Graph, toxic combinations, remediation, dedup, onboarding | Primary vendor docs, public Helm charts, engineering blogs |
| `09-vendor-research-devsecops-and-opensource.md` | Snyk Kubernetes Monitor & Broker, Aqua kube-bench/kube-hunter/Aqua platform, Sysdig KSPM/NIA/Runtime Insights/Falco, Kubescape, Fairwinds Polaris/Pluto, Popeye, Prowler, Trivy Operator; CIS/OWASP/NIST/NSA/MITRE standards, VEX, Sigstore | GitHub source code & RBAC/CRD manifests, primary docs |
| `10-vendor-research-native-cloud-posture.md` | AWS Security Hub CSPM (incl. 2026 control retirements), GuardDuty EKS Protection, EKS Cluster Insights, AWS Inspector; GKE Security Posture, SCC Compliance Manager & deprecations, GKE CIS guidance; Microsoft Defender for Cloud (incl. multicloud GKE/AWS policy extensions), Azure Policy, Arc cluster connect | Primary AWS/GCP/Azure docs fetched 2026-12-28 |

Every research file ends with a "What KubeHunt adopts / rejects" decision table so research leads directly to engineering choices rather than trivia.

### Part 3 — UI/UX, Visualization, and Icons standards

| File | Topic |
| --- | --- |
| `11-uiux-information-architecture.md` | Navigation & routes (avoiding existing `/connections`, `/targets`, `/clusters` collisions), scope selector, cloud overview, multi-cloud onboarding wizard, preflight UX, live scan progress, cloud finding detail, tables & query UX, empty/partial/error states |
| `12-visualization-and-graphs.md` | Chart & graph standards adapted to KubeHunt's server-rendered Go SVG (`internal/chart`) + strict CSP + table-driven `charts.js`; validated color palettes; 10 exact graph/chart specifications; icons on graphs; table twins |
| `13-icons-and-branding.md` | `static/icons.svg` sprite rules (`viewBox="0 0 16 16"`, 1.5px stroke), full icon ID catalog for K8s/cloud/IAM resources, official Kubernetes icons & license, AWS/GCP/Azure brand logo rules, trademark attribution strings |
| `14-accessibility-performance-and-testing.md` | WCAG 2.2 AA, computed contrast table on KubeHunt's real CSS tokens (including the light-mode `--medium` fix), keyboard & ARIA for graphs, reduced motion & forced colors, `speed_test.go` budgets, browser fixtures, localization/timezone |

### Part 4 — Project management & implementation prompts

| File | Topic |
| --- | --- |
| `pm/PM-CHARTER-AND-ROADMAP.md` | Product charter, epics & user stories with Given/When/Then acceptance criteria, effort estimates, dependency graph, risk register, release gates, definition of done, KPIs |
| `pm/PM-EXECUTION-PROMPT.md` | Ready-to-paste master PM prompt plus per-epic implementation prompts for coding agents, and EC2 verification commands |
| `pm/backlog.json` | Machine-readable epics and GitHub issues with labels, milestones, bodies, and acceptance criteria; ready to push to `sametsenturka/kubehunt` when implementation is approved |

---

## 3. Verified environment & access facts (2026-12-28)

- **GitHub repository `sametsenturka/kubehunt`:** accessible. HTTPS `git fetch`/`git ls-remote` work. GitHub REST API authenticated via the user's git credential manager token (`GET /repos/sametsenturka/kubehunt`) succeeds: 0 open PRs, 0 open issues at verification time. Recent merges on `main`: #1–#15 (`b010c15 Show the console in the README (#15)`).
  - Note: `gh` CLI is **not installed on PATH** on this Windows workstation. Use `git` plus the GitHub REST API (`https://api.github.com`) or install GitHub CLI if preferred.
  - The local clone at `C:\Users\samet\Projects\kubehunt-preview` is checked out on `claude/project-thread-au3ty3` and has untracked local files (`ec2-setup.sh`, tunnel logs). Do **not** build this feature on that checkout directly; use a dedicated git worktree or clean clone branched from `origin/main`.
  - `C:\Users\samet\GolandProjects\kubehunt` and `C:\Users\samet\Documents\ChatGPT\kubehunt` are **not** the upstream repo (the former falls inside a parent `File-I/O` git repo; the latter is a sandbox-owned folder). The canonical clone is `C:\Users\samet\Projects\kubehunt-preview` (`origin` = `https://github.com/sametsenturka/kubehunt.git`).
- **EC2 demo server:** instance `i-06ee51715410638bc` (`c7i-flex.large`, `eu-north-1a`, private IP `172.31.30.71`, state `running`), region `eu-north-1` (account `864336760739`).
  - SSM agent is `Online` (`PingStatus: Online`, agent `3.3.5828.0`).
  - SSM `AWS-RunShellScript` verified working: `kubehunt.service` is `active (running)` on loopback port `8080` (`curl http://127.0.0.1:8080/` returned **HTTP 200**). The instance runs k3s `v1.35.12+k3s1` (`Ready` node) with `Kubeconfig` at `/var/lib/kubehunt/kubeconfig` and data in `/var/lib/kubehunt/data`.
  - Binary: `/usr/local/bin/kubehunt`; previous binary `/usr/local/bin/kubehunt.previous`. Pre-upgrade data backups follow `/var/lib/kubehunt/data-backup-before-<shortsha>`.
  - SSM `start-session` interactive port-forwarding requires interactive session privileges; if an automated session is policy-blocked, verify via `AWS-RunShellScript` + `curl http://127.0.0.1:8080/...` over SSM (no new inbound security-group rules — the dashboard has no public exposure by design).
  - AWS profile defaults: `~/.aws/config` already sets region `eu-north-1`. Other profiles/accounts in `eu-central-1` may be denied by an org SCP — always pass `--region eu-north-1` for this demo account.

---

## 4. Codebase naming & reuse rules (non-negotiable)

These prevent naming collisions discovered during code review of `b010c15`:

| Concept | Correct KubeHunt name | What NOT to call it (already taken) |
| --- | --- | --- |
| Inbound AWS/GCP/Azure account credentials + scope | `CloudAccount` (table `cloud_accounts`, route `/clouds/accounts`, API `/api/v1/cloud-accounts`) | `Connection` — `store.Connection` / `connections` table / `/connections` page is **outbound** SIEM & ticket delivery (`internal/connect/config.go`: `splunk`, `datadog`, `elastic`, `ocsf`, `file`, `jira`, `servicenow`, `github`). |
| A discovered or registered cluster on a cloud provider | `CloudCluster` (table `cloud_clusters`) | Bare `Target` — `work.Target` / `store/targets.go` / `/targets` page is **remediation SLA due-date policy**, while `console.targets` in `internal/web/target.go` holds `clusterTarget` scan state. |
| Grouping of cloud environments for dashboard scope | `CloudEnvironment` or reuse existing cluster scope selector extended with provider facets | `selection` cookie key `kubehunt-cluster` breaking change — extend compatibly (see `11`). |
| Remediation SLA due days | Existing `work.Target` (untouched) | Do not rename SLA targets to "Remediation Policies" only in code comments while leaving UI routes broken. |
| Rule IDs for cloud-native checks | `KSCAN-EKS-NNN`, `KSCAN-GKE-NNN`, `KSCAN-AKS-NNN` | Do not reuse existing `KSCAN-K01`–`K10` rule numbers for different semantics; cross-reference via `RelatedOWASP` or `OWASPMappings`. |
| Secret input format in CLI/config | Existing `env:NAME` and `file:/path` (`readSecret` in `internal/cli/serve.go`, `internal/notify/secret.go`) | Raw plaintext tokens in YAML, CLI flags (visible in `ps` / command history), or SQL `config` columns. |

---

## 5. How to implement against these standards

1. Read `00` (this file), `01`, `03` before writing any code.
2. Implement strictly in the phase order of `pm/PM-CHARTER-AND-ROADMAP.md`. Do not start Phase 3 relay agents before Phase 1 remote token providers pass tests with race detection.
3. Never weaken `validateClusterTransport` (HTTPS only, `insecure-skip-tls-verify` forbidden) or `readOnlyTransport` to make a check work. If a control requires kubelet filesystem access, either model it from the cloud API (see `02`/`04`) or mark it `NotAssessed` with a clear `Reason` (`03`, `04`).
4. Add tests in the same package style as KubeHunt (`*_test.go`, `race_test.go` for race-flag awareness, `speed_test.go` budgets, `usability_test.go`, `openapi.json` parity test — `internal/web/api.go` comment: *"The file openapi.json describes it, and a test compares both"*).
5. All external vendor behavior claims in Part 2 are dated to December 2026 and cite sources. Before implementing a specific vendor import (e.g., Security Hub or SCC filters), re-verify the cited API doc version.

---

## 6. Glossary

| Term | Meaning in KubeHunt cloud scanning |
| --- | --- |
| **Cloud Context** | Normalized, read-only snapshot of cloud control-plane metadata for one cluster (account/project/subscription, region, VPC/VNet ID, endpoint access config, KMS key manager, IAM trust relationships for service accounts, node group security settings, native posture source status). Stored as JSON on the scan so evaluation is reproducible. |
| **Cloud Capability** | A `domain.CapabilityID` for a cloud read operation (e.g. `aws.eks.cluster.describe`) mapped to synthetic `ResourceKind` gap keys so `engine.assess` reports `not_assessed` when that cloud read failed or was not permitted. |
| **External Evidence** | Findings produced by someone else's scanner (AWS Security Hub, GuardDuty, EKS Cluster Insights, GKE Security Posture / SCC, Microsoft Defender for Cloud, user-supplied kube-bench JSON, CRDs). Never run through KubeHunt's deterministic engine; stored in `cloud_evidence`, shown with source and freshness, and mapped only to `Partial` in compliance controls. |
| **Managed Surface** | Parts of a cluster the cloud provider manages (EKS/AKS/GKE control plane flags, GKE Autopilot nodes, EKS Auto Mode nodes). Controls on the managed surface are `NotApplicable` or `NotAssessed` by documented rule, never silently passed. |
| **Preflight** | Non-destructive capability check before a scan. At the Kubernetes layer it issues real `GET ...?limit=1` requests (never `POST` `SelfSubjectAccessReview`, which `readOnlyTransport` forbids). At the cloud layer it calls `GetCallerIdentity` / `cloudresourcemanager.projects.get` / ARM subscription metadata and one real read per cloud API family. |
