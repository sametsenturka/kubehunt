<div align="center">
  <img width="240" height="182" alt="KubeHunt logo" src="https://github.com/user-attachments/assets/77c72662-c71d-455e-97f9-1e3f940b681d" />
  <h1>KubeHunt</h1>
  <p><strong>Find, understand, and fix security problems in Kubernetes, from the terminal, in CI, or in a web console for the whole organization.</strong></p>
  <p>Mapped to the <a href="https://owasp.org/www-project-kubernetes-top-ten/">OWASP Kubernetes Top 10:2025</a>. Read-only on your clusters.</p>
  <p>
    <a href="#installation">Install</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#web-console">Web console</a> ·
    <a href="#reports-and-ci">CI</a> ·
    <a href="#rest-api">API</a> ·
    <a href="#cli-reference">CLI reference</a>
  </p>
</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/screenshots/executive-dark.png">
  <img alt="Executive dashboard with the posture score, open findings over time, and donut charts by severity, source, and team" src=".github/screenshots/executive-light.png">
</picture>

> [!IMPORTANT]
> KubeHunt is under active development. A category without findings is not a pass: every report states what was evaluated, what was evaluated in part, and what was not assessed.

## A look at the console

All pictures show made-up example data. Select one to see it in full size.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href=".github/screenshots/overview-light.png"><img alt="Overview with open findings over time and three donut charts" src=".github/screenshots/overview-light.png"></a>
      <p><strong>Overview.</strong> Open findings over time, what stands out, and the state of every cluster.</p>
    </td>
    <td width="50%" valign="top">
      <a href=".github/screenshots/findings-light.png"><img alt="List of findings with filters and a chart" src=".github/screenshots/findings-light.png"></a>
      <p><strong>Findings.</strong> Search with a query language, filter, group, assign, and export.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href=".github/screenshots/vulnerabilities-dark.png"><img alt="Vulnerability dashboard in the dark theme" src=".github/screenshots/vulnerabilities-dark.png"></a>
      <p><strong>Vulnerabilities.</strong> Which image update removes the most risk, with KEV and EPSS.</p>
    </td>
    <td width="50%" valign="top">
      <a href=".github/screenshots/images-dark.png"><img alt="List of images with their risk in the dark theme" src=".github/screenshots/images-dark.png"></a>
      <p><strong>Images and packages.</strong> What is inside every image, and its bill of materials as a download.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href=".github/screenshots/signals-light.png"><img alt="Signals over time, by severity, detection, and identity" src=".github/screenshots/signals-light.png"></a>
      <p><strong>Signals.</strong> Signs of an attack in the audit logs of the API servers.</p>
    </td>
    <td width="50%" valign="top">
      <a href=".github/screenshots/attack-light.png"><img alt="Matrix of the MITRE ATT&amp;CK techniques for containers" src=".github/screenshots/attack-light.png"></a>
      <p><strong>ATT&amp;CK map.</strong> The attacker techniques that your open findings make easier.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href=".github/screenshots/compliance-light.png"><img alt="Compliance scores of four frameworks" src=".github/screenshots/compliance-light.png"></a>
      <p><strong>Compliance.</strong> CIS, NSA/CISA, OWASP, and Pod Security Standards, with evidence for auditors.</p>
    </td>
    <td width="50%" valign="top">
      <a href=".github/screenshots/catalog-light.png"><img alt="Asset catalog with owners and teams" src=".github/screenshots/catalog-light.png"></a>
      <p><strong>Assets.</strong> Everything in your clusters, who owns it, and how risky it is.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href=".github/screenshots/teams-light.png"><img alt="Teams with their open findings" src=".github/screenshots/teams-light.png"></a>
      <p><strong>Teams.</strong> What each team owns, has to fix, and fixed on time.</p>
    </td>
    <td width="50%" valign="top">
      <a href=".github/screenshots/connections-light.png"><img alt="Connections and tickets" src=".github/screenshots/connections-light.png"></a>
      <p><strong>Connections.</strong> Findings go to Splunk, Datadog, and others, and become tickets in Jira.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href=".github/screenshots/paths-light.png"><img alt="Two correlated attack paths" src=".github/screenshots/paths-light.png"></a>
      <p><strong>Attack paths.</strong> Chains of configuration from an entry point to a sensitive permission.</p>
    </td>
    <td width="50%" valign="top">
      <a href=".github/screenshots/operations-light.png"><img alt="Security operations dashboard with new and resolved findings" src=".github/screenshots/operations-light.png"></a>
      <p><strong>Dashboards.</strong> Six ready ones, and an editor for your own.</p>
    </td>
  </tr>
</table>

The console has a light and a dark theme, works on a phone, and can be used with the keyboard alone. [Web console](#web-console) explains every page.

## What KubeHunt does

KubeHunt connects to the Kubernetes cluster selected by your kubeconfig, builds a normalized in-memory view of the cluster, evaluates explicit security rules, constructs a typed relationship graph, and reports an inventory plus findings. It can also scan the container images that the cluster runs and a source code directory.

The scanner is deliberately deterministic: findings come from Kubernetes objects, documented Kubernetes semantics, and explicit graph relationships. Neither an LLM nor the anomaly model decides whether a resource is vulnerable.

### Finds problems

- OWASP K01:2025 workload configuration checks.
- OWASP K02:2025 effective RBAC analysis across subjects, bindings, roles, and permissions.
- OWASP K03:2025 Secret environment-reference checks without reading Secret values.
- OWASP K04:2025 Pod Security Admission, ValidatingAdmissionPolicy, and validating webhook checks.
- OWASP K05:2025 per-Pod native NetworkPolicy isolation and broad allow-rule checks.
- OWASP K06:2025 potential Service, Ingress, and Kubernetes API endpoint exposure indicators.
- OWASP K07:2025 checks for explicit insecure flags on recognized kube-apiserver, kubelet, and etcd containers.
- OWASP K08:2025 indicators for workload identities, metadata-service egress, and static cloud credential references.
- OWASP K09:2025 checks for anonymous RBAC, default ServiceAccount credential automount, and explicit kubelet anonymous authentication.
- OWASP K10:2025 checks for explicit empty API-server audit policy and local audit log settings.
- Known vulnerabilities in container images, with CVSS scores, fixed versions, known-exploited status, and exploitation probability.
- Static analysis of Go, Python, JavaScript, TypeScript, Dockerfiles, and Kubernetes manifests.
- Your own rules as YAML with CEL expressions, tests, and versions.
- Detections of attacks in the audit log of the Kubernetes API server.

### Explains the risk

- An in-memory attack graph with stable node identifiers and evidence-bearing semantic edges.
- High-confidence correlation for Pod creation and RBAC modification opportunities.
- A network reachability graph that combines NetworkPolicies, Services, and Ingresses.
- A transparent context score that orders findings and lists every point.
- Local anomaly detection for unusual workloads and identities, kept apart from findings.
- Coverage per OWASP category: evaluated, partial, or not assessed.
- Compliance reports for the CIS Kubernetes Benchmark, the NSA/CISA hardening guide, the Pod Security Standards, and your own frameworks.

### Fits into your work

- A web console with the history of every finding, dashboards, search, scheduled scans of several clusters, roles, single sign-on, an audit trail, and a REST API.
- A gate for pull requests that blocks new problems by your policy, and never old ones.
- A software bill of materials for one image or a whole cluster, as CycloneDX 1.6 or SPDX 2.3.
- Terminal, versioned JSON, and SARIF 2.1.0 reports, and a severity threshold for CI.
- Connections to Splunk, Datadog, Elasticsearch, and any OCSF target, and tickets in Jira, ServiceNow, and GitHub.

### Reads your cluster with care

- Client-side enforcement of read-only Kubernetes API access.
- Cluster inventory across 19 Kubernetes resource types, including ReplicaSets, Jobs, and CronJobs.
- Analysis of regular and init containers, plus ephemeral containers where the applicable rule supports them.
- Deduplication of supported controller templates and their child Pods.
- Namespace and kubeconfig-context selection.

## Installation

### Requirements

- [Go 1.26 or newer](https://go.dev/doc/install), unless you use a release archive
- Access to a Kubernetes cluster
- A trusted [kubeconfig](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/) containing the target context
- Kubernetes credentials with the read permissions listed in [Required Kubernetes permissions](#required-kubernetes-permissions)

`kubectl` is useful for checking contexts and permissions, but KubeHunt itself connects with `client-go` and does not shell out to `kubectl`.

### Download a release

Each [release](https://github.com/sametsenturka/kubehunt/releases) has archives for Linux, macOS, and Windows on amd64 and arm64, a `SHA256SUMS` file, and a build provenance attestation. Verify an archive before you use it:

```bash
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify kubehunt_*_linux_amd64.tar.gz --repo sametsenturka/kubehunt
```

### Install with Go

```bash
go install github.com/sametsenturka/kubehunt/cmd/kubehunt@latest
kubehunt version
```

Go installs the executable under `$(go env GOPATH)/bin`. Add that directory to your `PATH` if `kubehunt` is not found.

For the current PowerShell session on Windows:

```powershell
$env:Path += ";$(go env GOPATH)\bin"
kubehunt version
```

### Build from source

Linux and macOS:

```bash
git clone https://github.com/sametsenturka/kubehunt.git
cd kubehunt
go build -trimpath -o ./kubehunt ./cmd/kubehunt
./kubehunt version
```

Windows PowerShell:

```powershell
git clone https://github.com/sametsenturka/kubehunt.git
Set-Location kubehunt
go build -trimpath -o .\kubehunt.exe .\cmd\kubehunt
.\kubehunt.exe version
```

## Quick start

Check the context that Kubernetes tools currently use:

```bash
kubectl config current-context
kubectl config get-contexts
```

Scan every namespace in the current context:

```bash
kubehunt scan cluster
```

Scan a specific context:

```bash
kubehunt scan cluster --context docker-desktop
```

Scan one or more namespaces:

```bash
kubehunt scan cluster --namespace production
kubehunt scan cluster -n production -n payments
kubehunt scan cluster -n production,payments
```

Use a specific kubeconfig file:

```bash
kubehunt scan cluster --kubeconfig /path/to/kubeconfig --context my-context
```

PowerShell example:

```powershell
kubehunt scan cluster --kubeconfig "$HOME\.kube\config" --context docker-desktop
```

Start the web console with the current context:

```bash
kubehunt serve
```

Then open `http://127.0.0.1:8080`. The console runs the same deterministic scan as `scan cluster`, records every result, and shows what changed. The next sections explain it.

## Web console

| Page | Content |
| --- | --- |
| Overview | What needs attention, open findings over time, what to fix first, and the state of each cluster |
| Dashboards | Six ready dashboards and your own ones |
| Signals | Signs of an attack in the audit logs of the API servers, what each detection can see, and the state of each log |
| Findings | Search, filter, group, and export findings. Every list has its own address, so you can bookmark or share it. |
| Assistant | Your questions to a language model about a finding, an asset, or an attack path, with the evidence for each sentence |
| Attack paths | Correlated paths, verification, and optional AI-assisted hypotheses |
| Network map | Permitted connections of one workload, with the same data in a table |
| Changes | Cluster objects that were added, removed, or changed, next to the findings that opened or closed with them |
| Scans | Every scan with its duration and result, and a comparison of any two |
| Inventory | Every object that the scan read |
| Coverage | What each OWASP category evaluated and which resource kinds could not be read |
| All assets | Everything that the scans found, with its owner, risk, settings, and connections |
| Teams | What each team owns and has to fix, and the workloads that nobody owns |
| Asset risk | One score for each workload, identity, namespace, image, and node, and suggestions for critical assets |
| ATT&CK map | The MITRE ATT&CK techniques for containers that open findings ease, and the ones that KubeHunt has rules for |
| Compliance | The controls of security frameworks, with a score, its trend, and evidence for auditors |
| Images and packages | **Vulnerabilities** lists what the last scan of a cluster found. **Images** shows every image with its workloads, packages, layers, and highest risk, and downloads its bill of materials. **Packages** finds a package or a version in all images of all clusters. Requires `--images`. |
| Code security | Issues with source context. Requires `--code PATH`. |
| Unusual settings | Unusual workloads and identities, with the features that explain them |
| Reports | Findings and dashboards as files that KubeHunt makes at fixed times |

Press `Ctrl+K` (`Cmd+K` on macOS) to open any page, object, or finding, and `/` to search. Every chart also has a table, and works with the keyboard. The console follows the light or dark setting of your system, and the button in the top bar changes it.

### History

KubeHunt stores its history in one SQLite file in the user configuration directory, or in the directory of `--data`. Only your account can read the directory. `--ephemeral` keeps everything in memory instead.

A finding keeps its identity across scans, with three states:

| State | Meaning |
| --- | --- |
| Open | The last scan saw it |
| Resolved | A complete scan of the same scope proved that it is gone. If it returns, it is the same record with a counter, not a new finding. |
| Not observed | The last scan could not check it, for example because a permission is missing. It still counts as open. |

A failed or interrupted scan is recorded and changes no finding. By default, KubeHunt keeps complete scan results for 90 days, measurements for 15 months, and audit records for 365 days. **Settings > Retention** changes these periods.

### Search

```text
severity:(critical OR high) namespace:prod-* -team:platform risk:>=70 first_seen:>=-7d
```

A space means AND. Use `OR`, parentheses, a minus sign to exclude, `*` for any text, and `>`, `>=`, `<`, `<=` for numbers and times. The search box completes fields and values, and points at the exact place of a mistake. **Views** saves a list with its columns and chart.

### Dashboards

The editor has 18 types of widgets, such as time series, top lists, donuts, heatmaps, treemaps, flows, and forecasts. Move and resize them with the mouse, or with the arrow keys and `Shift`. Each save keeps the version before for 90 days, so you can restore it. A click on a point opens the list of exactly the findings behind it. TV mode shows one dashboard or several in rotation.

Two kinds of statistics help you to look at the right place. They never create a finding and never change a severity:

- **Unusual increases** compares each day with the days before. On 10,000 random series without any real change, it marked 1.64% of the days, so expect a false mark now and then. You can mark a day as expected.
- **Forecast** continues the current trend and shows a range. It stays empty while there is no clear trend.

### Triage, cases, and targets

- **Inbox** lists what nobody has looked at, what is assigned to you, and what is late. Set a status, an owner, tags, or a due date for one finding or for many, and undo it. A mute needs a reason and an end date, and an accepted risk also needs a note.
- **Automation** has rules that assign, tag, or mute findings after every scan. A preview shows what a rule would do. A mute rule that hides many findings asks for a second confirmation.
- **Targets** sets the days to fix by severity, and measures how many findings were fixed on time.
- **Cases** collects findings, tasks, and notes of one piece of work. A response plan adds its tasks to a new case.

### Monitors and notifications

A monitor runs after every scan. It watches for new findings, a limit, a change against an earlier period, an unusual day, late findings, or problems with the scans. Before you save it, a preview shows how many messages it would have sent in the past 30 days. A monitor sends a message only when its state changes, or as a reminder if you ask for one. The first scan of a cluster sends one summary.

An administrator adds the channels: email, Slack, Microsoft Teams, PagerDuty, or a webhook. Rules for them:

- A secret is never typed into the console. A channel names it as `env:KUBEHUNT_NAME`, or as a file in the directory of `--notify-secrets`.
- KubeHunt connects only over TLS, does not follow redirects, does not use a proxy, and refuses addresses in private networks. `--notify-internal` allows a host or a network of your own.
- A message has the title, severity, object, cluster, and team of up to ten findings, and never their evidence.
- A message that fails is tried again after 1, 5, and 30 minutes, and after 2 and 12 hours. Then **Settings > Channels** lists it as undeliverable.
- Links need `--external-url`.

A **downtime** holds messages back for a time, once or repeatedly, for everything, one monitor, a cluster, a namespace, or a team. What is still wrong at the end is sent then.

A webhook gets JSON with the same `id` on every attempt. Check the `X-KubeHunt-Signature` header before you trust it:

```python
import hashlib, hmac, time

def valid(key: bytes, header: str, body: bytes) -> bool:
    parts = dict(part.split("=", 1) for part in header.split(","))
    expected = hmac.new(key, parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"]) and abs(time.time() - int(parts["t"])) < 300
```

### Connections

**Settings > Connections** brings findings to the systems where people already work. Only an administrator adds one, and nothing goes out before the administrator turns it on. **Try the connection** sends a sample event, or looks at the settings of a system with tickets, and shows the answer.

| Target | What it gets |
| --- | --- |
| Splunk | Events for an HTTP Event Collector. Saved searches and a dashboard are ready to download. |
| Datadog | Logs for the intake of your site. |
| Elasticsearch | Documents in the Elastic Common Schema, in a data stream or an index. |
| OCSF over HTTPS | JSON in the Open Cybersecurity Schema Framework 1.10.0 for any address. |
| File | The same OCSF as JSON lines in the directory of `--export-dir`. A file is renamed at 100 MB, and the five newest old files stay. |
| Jira Cloud | Issues in a project. |
| ServiceNow | Records in a table, such as `incident`. |
| GitHub Issues | Issues in a private repository. A public one is refused, because everyone could read the findings. |

For the systems that get events:

- With **Also send the signs of an attack**, signals go out too, when they appear and when their status changes. In OCSF they are Detection Findings.
- Only changes go out: a finding is new, resolved, back, or has another severity, status, owner, or mute. You can also ask for every open finding after each scan.
- Every event arrives at least once. After a lost answer it can arrive twice with the same ID, so remove duplicates by `event_id`. The field is `metadata.uid` in OCSF, and `event.id` in Elasticsearch, which drops the copy itself.
- A batch has at most 500 events or 1 MB.

For the systems with tickets:

- One ticket is for one root cause, such as one package in one image, or for one finding. The same cause never opens a second ticket in a connection.
- People open tickets from a finding. KubeHunt opens them by itself only if you choose that, up to a daily limit, and never for what the first scan of a cluster finds.
- When a ticket is closed there, the status of its findings becomes **Done**, and the next scan checks the fix. If the problem is still there, the ticket gets a comment.
- When a scan proves the fix, the ticket gets a comment. Closing it is a separate choice, and for ServiceNow it works only with the table `incident`.

For all of them:

- A secret is never typed into the console. The rules for secrets, TLS, and addresses inside your network are those of the notifications above, with the same flags.
- Evidence stays in KubeHunt unless you turn it on for a connection.
- A connection that fails is tried again on the same schedule as a notification. Then it stops, and an administrator can start it again. Nothing is lost in between.

The tests check every target against a server that plays its part, and the OCSF events against the published schema. No target has been tried with a real account yet.

### Reports

The export menu of **Findings** gives the current filter as CSV, JSON, SARIF, or a printable report. A dashboard has a printable report too. A file holds at most 100,000 findings, 25,000 in SARIF, and a printable report lists the first 2,000. The file says when something is missing. Text that a spreadsheet would run as a formula stays text.

A printable report is one HTML file for A4 or Letter without outside links, so it also opens without a network. Its first page names the clusters, the time of their last scans, the filter, what the person can see, and what was not assessed.

**Schedule a report** in the same menus makes the file every day, week, or month, or by a cron expression, in a time zone of your choice. KubeHunt always makes it with what its owner can see at that moment. If the owner loses the account or the permission, the report stops and administrators see why.

- Files stay for 30 days next to the database. The **Reports** page shows the SHA-256 checksum of each.
- An email channel can send the file. An administrator first allows the domains of recipients in **Settings > Report delivery**. The text of the email has only totals.
- PDF files need a Chromium or Chrome browser: `kubehunt serve --chromium /usr/bin/chromium`. It runs without network access. Without it, a PDF report arrives as an HTML file that prints the same way.
- Every export, scheduled file, and download is in the audit trail.

### Signals

The scans show what an attacker could use. Signals show what somebody does: KubeHunt reads the audit log of the Kubernetes API server and looks for signs of an attack in it.

| Detection | What it reports |
| --- | --- |
| `KDET-001` | An anonymous request that succeeded |
| `KDET-002` | A command or a shell in a pod |
| `KDET-003` | 20 different Secrets read by one identity within 5 minutes |
| `KDET-004` | An identity that reads Secrets for the first time |
| `KDET-005` | The role `cluster-admin` granted to somebody |
| `KDET-006` | A service account token for a new identity |
| `KDET-007` | A privileged pod, or one with access to its node |
| `KDET-008` | A new workload in `kube-system` |
| `KDET-009` | 50 refused requests of one identity within 10 minutes |
| `KDET-010` | Deleted events, admission webhooks, or admission policies |
| `KDET-011` | A service account used from a new public address |
| `KDET-012` | A new CronJob |

The log gets to KubeHunt in one of three ways. KubeHunt never changes the API server.

- **From a file.** On the control plane, start KubeHunt with `--audit-log /var/log/kubernetes/audit.log`. It follows the rotation, and continues where it stopped after a restart. With several clusters, write `--audit-log CONTEXT=PATH`, or `auditLog` in the file of `--config`.
- **From the webhook of the API server, or a log shipper.** They send events to `/api/v1/ingest/audit/CLUSTER`, with an API key that has the scope `ingest` and nothing else. This needs `--auth` and HTTPS, because an API server leaves out the key over HTTP. **Signals > Audit logs** has the webhook file ready to download. One request can have 10 MB, and one cluster 100,000 events in a minute. What is over the limit gets the answer 429, and the page counts it.
- **Once.** `kubehunt audit-log analyze FILE...` reads a log without a cluster and prints what it finds. Detections that compare with the past are not assessed there.

`kubehunt audit-log policy` prints an audit policy with everything that the detections need. If your own policy leaves out something, the page names the detections that are not assessed.

What you should know:

- KubeHunt keeps no copy of the log. It drops the content of every request while it reads it, also the command of an exec session, and stores only who did what, when, and from where. The first 100 events of a signal stay for 30 days, and signals for 15 months.
- Detections of something new watch for 14 days before they report. The page shows the time that is left.
- Events of one detection and one identity within an hour are one signal. Findings of the same identity or workload get the label **Signs of exploitation** and move up in the inbox.
- A log without an event for 15 minutes counts as silent, and the console says that nobody watches this cluster.
- The control plane and the kubelets have exceptions for their normal work. You can change them, and add your own.
- A monitor of the kind **Signs of an attack** sends a message, and a connection can send signals to your SIEM.
- KubeHunt cannot block anything. It sees requests to the API, and not what a process does in a container.
- The API server writes an exec session into the log when the session ends. A list of Secrets counts as one, because the log does not say how many were in it. Events older than 24 hours do not count. A stolen token that is used from another private network is not found.

### Assistant

The assistant answers questions about one finding, asset, or attack path. Press **Investigate** there. It needs a language model that you choose: an administrator enters the address of an API that is compatible with OpenAI under **Settings > Assistant**, the model, and where the key is. KubeHunt takes only `env:NAME` or `file:/path` and never stores the key. The model has to support tool calls. The address has to use HTTPS, and a model inside your network needs `--notify-internal`. Without a model, everything else works as before.

- You see the first message word by word, and nothing leaves KubeHunt before you agree. You agree again for every question.
- The model can then ask for more with eight tools that only read. It sees what you may see, and nothing else. It gets at most 12 tool calls and two minutes, and you can stop it.
- The answer has four parts: what is known, what is not known, the possible impact, and suggested steps. Each sentence has to name records that the model really read. KubeHunt checks that, and marks every other sentence as **Unverified**. A link shows that the record exists, not that the sentence is right.
- KubeHunt adds the rules that the last scan did not assess, whatever the model says about them.
- The page lists every tool call with its question and the number of results.
- The assistant changes nothing: no severity, no score, no status. **Add to case** copies the answer into a case as a note, with its marks.
- Only you can read your questions, and only while you may see their subject. They stay as long as the scan history.

Names in a cluster can hold text that tries to give the model orders. The model gets them as data and is told so, and it has no tool that could change something. Read its answer with the same care as any other text from outside.

### AI tools over the Model Context Protocol

An AI tool outside of KubeHunt can read the same data with the [Model Context Protocol](https://modelcontextprotocol.io). There are eight tools: `search_findings`, `get_finding`, `get_attack_paths`, `get_entity`, `query_analytics`, `compare_scans`, `get_compliance`, and `list_signals`. All of them only read.

On the computer with the data of the console, the AI tool starts KubeHunt by itself:

```json
{
  "mcpServers": {
    "kubehunt": { "command": "kubehunt", "args": ["mcp"] }
  }
}
```

This way sees everything in the data directory, like every other program of the same user. For a console on another computer, use its address with an API key that has the scope `view`. The console needs `--auth`:

```json
{
  "mcpServers": {
    "kubehunt": {
      "type": "http",
      "url": "https://kubehunt.example.com/mcp",
      "headers": { "Authorization": "Bearer ${KUBEHUNT_KEY}" }
    }
  }
}
```

A key sees what its owner sees, and anything else does not exist for it. One answer has at most 50 records and 100 KB, says when something was left out, and has a cursor for the rest. Every answer has the time of the scan and what the scan did not assess. The audit trail records each call with the name of the tool and the number of results. What the AI tool then does with the data is up to that tool and its provider.

### Compliance

The **Compliance** page reads the last scan of each cluster in the terms of a framework:

| Framework | Version | What is checked |
| --- | --- | --- |
| OWASP Kubernetes Top 10 | 2025 | Every rule of KubeHunt |
| CIS Kubernetes Benchmark | 2.0.0 for Kubernetes 1.34 and 1.35, 1.12.0 for 1.32 and 1.33 | The controls that the Kubernetes API can show, mostly section 5. Files on nodes need another tool. |
| NSA and CISA Kubernetes Hardening Guide | 1.2 | Pods, networks, identities, and audit logs |
| Pod Security Standards | Baseline and Restricted | Workloads that would not pass |

KubeHunt chooses the version of the benchmark by the Kubernetes version of the cluster, and says so if none fits. A control has one of these results:

- **Passed**: at least one object was checked, and none failed.
- **Failed**: at least one object failed. If all of them are muted, the control is marked as an exception.
- **Needs a person**: KubeHunt checks only a part of the control, or nothing. The note says what to look at.
- **Not assessed**: the scan could not read what it needs, for example because of a missing permission or a managed control plane.
- **Not applicable**: the cluster has no such object. The control does not count.

The score is the weighted share of passed controls: critical 8, high 6, medium 3, low 2, info 1, where the share of critical controls is squared. Severities without a result do not count. Next to it is the coverage, which is the share of controls that passed or failed. Below 50% the score is pale, because it says little. A second score leaves out muted findings.

**CSV** and **Evidence report** give auditors every control with the scan number, the time, the number of checked objects, and the failing ones with the reasons of exceptions. This result does not replace a certificate or an official audit.

Administrators add their own frameworks as JSON in **Settings > Frameworks**, also starting from a copy of an existing one. A control names rules that check it completely (`rules`), rules that check a part of it (`partial`), or only a `note`. An own rule can also name the controls that it belongs to. An unknown rule is refused.

### Own rules

**Rules** lists every check of KubeHunt with its last result, and the rules that your organization writes. An own rule is a YAML document with an expression in the [Common Expression Language](https://cel.dev/) (CEL), the language of Kubernetes admission policies:

```yaml
id: ORG-001
title: Production workloads must set memory limits
severity: medium
match:
  kinds: [Deployment, StatefulSet]
  namespaces: ["prod-*"]
expression: object.containers.all(c, has(c.resources.limits.memory))
message: '"A container of " + object.name + " has no memory limit."'
remediation: Set resources.limits.memory for every container.
frameworks: ["custom:platform-baseline/3.2"]
tests:
  - name: no limit
    object: { containers: [{ name: app }] }
    expect: fail
  - name: with a limit
    object: { containers: [{ name: app, resources: { limits: { memory: 512Mi } } }] }
    expect: pass
```

An object passes if the expression is true. `object` is the object as KubeHunt stores it, and the editor lists its fields. Values of environment variables and Secrets are not part of it. The editor shows the line and column of a mistake, runs the tests, and tries the rule on the last scan of each cluster without storing anything.

| State | What scans do |
| --- | --- |
| Draft | Nothing. Analysts and administrators write drafts. |
| Monitoring | Run the rule, and show what it would find only on its own page. Scores, monitors, and compliance do not change. |
| On | Create findings like every other rule. This needs at least one test that expects `pass` and one that expects `fail`, and all tests have to succeed. |
| Off | Nothing. Its open findings are closed. |

Only administrators change the state. Every save is a new version that never changes, and scans keep running the published one until an administrator publishes the next. The findings stay the same when the expression changes, and a new severity is written to their history. Two versions can be compared side by side, and an old one can be restored.

One expression can use 100 milliseconds and a fixed cost, and one rule 10 seconds in a scan. An object that does not fit in these limits, or stops the expression with an error, counts as not assessed, and the scan goes on.

Rules can live in Git. **Export own rules** writes them into one YAML file, and an import adds drafts or new versions. In CI, `kubehunt rules test ./rules` checks the files and runs their tests without a cluster, and `kubehunt scan cluster --rules ./rules` runs them all in a scan.

### Assets and owners

The **All assets** page lists clusters, namespaces, workloads, services, Ingresses, service accounts, users, groups, roles, images, and nodes. Search it like the findings, for example `team:none exposed:yes` or `kind:Deployment environment:production`, or see it as a treemap. The page of an asset shows its owner, risk, findings, changes, security settings, labels, and the assets that it is connected to.

An asset is its cluster, kind, namespace, and name. If somebody deletes an object and creates it again under the same name, its history stays, and the page says so. An asset that is gone stays for 90 days, or longer if a person made a decision about it. A kind that the last scan could not read is **not observed**, which does not mean that it is gone. KubeHunt does not list Secrets, and it hides values of labels and annotations that look like one.

The first of these that names a team decides the owner:

1. The team that a person sets on the page of the asset. This needs the analyst role.
2. A label or annotation of the asset itself: `kubehunt.io/team`, `app.kubernetes.io/part-of`, `team`, or `owner`.
3. The same for its namespace.
4. The ownership table.

An image without its own owner belongs to the team of the workload that uses it. Findings, targets, and automation rules follow the owner at once. Access that is limited to a team follows it too, so a person who can set owners decides who sees an asset.

Administrators change the label names and upload the ownership table in **Settings > Ownership**. The table is a CSV file:

```csv
cluster,namespace,kind,name,team,environment,criticality
production,payments,,,payments,production,
,payments,Deployment,api,payments-core,,critical
```

An empty column matches everything, and the most specific row wins. KubeHunt first shows what would change and which rows fit nothing. A file with a wrong row changes nothing at all. The last ten tables can come back.

The metric **Assets without an owner** is available for your dashboards. The API has the catalog at `/api/v1/assets`, and administrators can replace the table with `PUT /api/v1/ownership/table`, for example from a service catalog.

### Asset risk

The **Asset risk** page adds up the open findings on each workload, service account, user, group, namespace, image, and node. The score is between 0 and 100:

- Each root cause adds half of the risk score of its riskiest finding, multiplied by what is left up to 100. Info findings add a tenth. More findings with the same cause add nothing.
- All low findings together stay below 25, and all medium and low ones below 50. So many small problems cannot hide a critical one.
- A critical asset gets 20% more.
- Muted findings do not count. The panel shows the score without the mutes.
- The score says **at least** if the last scan could not check everything about the asset.

| Score | Band |
| --- | --- |
| 0 to 24 | Low |
| 25 to 49 | Medium |
| 50 to 74 | High |
| 75 to 100 | Critical |

A node counts the findings that let a workload on it escape to the node. A service account, user, or group counts the findings about its roles.

KubeHunt suggests an asset as critical if at least two of these are true: it can be reached from outside, its identity can do everything, its identity can read Secrets, more than five workloads can connect to it through a service, or a label says that it is in production. A person decides. A rejected suggestion does not come back. The label `kubehunt.io/criticality: high` or the ownership table also marks an asset, and KubeHunt never writes labels.

Use `critical_asset:true` in searches, monitors, and automation rules, and `asset:"Deployment/shop/web"` to find everything that counts on an asset. The API has the same data at `/api/v1/asset-risk`.

### ATT&CK map

The **ATT&CK map** page shows the [MITRE ATT&CK matrix for containers](https://attack.mitre.org/matrices/enterprise/containers/), version 20, in two layers:

- **Exposure** counts the open findings that make a technique easier. It does not mean that anyone used the technique. Vulnerabilities from the CISA KEV catalog count for *Exploit Public-Facing Application*.
- **Coverage** counts the rules of KubeHunt for each technique. A technique without a rule says so, and it lowers the coverage.

A technique is without exposure only if every rule for it was assessed in every selected cluster. Otherwise it says **Not assessed**, with the reason. A technique includes its sub-techniques. Muted and resolved findings do not count.

Choose a technique to see its rules, findings, attack paths, and fixes. **Navigator layer** downloads the map for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). The API has the same data at `/api/v1/attack`.

### Several clusters and scheduled scans

```bash
kubehunt serve --context production --context staging --schedule 6h --images
```

For different settings per cluster, list them in a file and use `--config clusters.yaml`:

```yaml
clusters:
  - name: production
    context: prod-admin
    kubeconfig: /etc/kubehunt/kubeconfig   # optional, like every field below
    namespaces: [shop, payments]
    schedule: "0 2 * * *"                  # an interval such as 6h, or a cron expression
    timezone: Europe/Istanbul
    images: true
    allowPartial: true
  - name: staging
    context: staging
    schedule: 12h
```

The shortest interval is five minutes. A scan that would overlap the previous one is skipped and recorded. After a failure, KubeHunt tries again with growing pauses of up to one hour. The other clusters continue. A cluster without a successful scan for twice its interval is shown as stale. KubeHunt never copies cluster credentials to its database.

### Accounts and roles

Without accounts, the console accepts only loopback addresses. Before you put it on a network, create an administrator and turn on accounts and HTTPS. KubeHunt refuses to start on any other address without both.

```bash
kubehunt user create ada --role admin
kubehunt serve --auth --listen 0.0.0.0:8443 --tls-cert tls.crt --tls-key tls.key \
  --external-url https://kubehunt.example.com:8443
```

| Role | Can do |
| --- | --- |
| Viewer | Read findings, dashboards, and reports |
| Analyst | Also work on findings and cases, start scans, schedule reports, verify paths, use AI analysis, and share dashboards |
| Admin | Also manage automation, targets, monitors, channels, users, schedules, and retention, and read the audit trail |

A viewer or analyst can be limited to namespaces or teams. The rest of the cluster then does not appear in lists, counts, search, exports, or the API. Pages that only make sense for a whole cluster are closed to that person. Such a role also cannot start scans.

For single sign-on, register `https://YOUR-ADDRESS/login/callback` at your OpenID Connect provider and add:

```bash
  --oidc-issuer https://id.example.com --oidc-client-id kubehunt \
  --oidc-client-secret env:KUBEHUNT_OIDC_SECRET \
  --oidc-group-role security=admin --oidc-group-role developers=viewer
```

A person whose groups have no role cannot enter. Secrets are accepted only as `env:NAME` or `file:/path`, never on the command line. Sessions end after 30 minutes without use, and after eight hours in any case.

### Audit trail

KubeHunt records sign-ins, refused requests, and every change, export, and scan, with the person, address, and time. The record is part of the same transaction as the change. Each record contains the hash of the one before, so `kubehunt audit verify` finds a record that somebody edited or removed. The chain does not stop a person who can write to the database file and recalculates every hash. If you need protection from that person, export the records regularly.

### REST API

Create a key in **Settings > API keys**. KubeHunt shows it once and stores only its hash.

```bash
curl -H "Authorization: Bearer $KUBEHUNT_KEY" \
  "https://kubehunt.example.com/api/v1/findings?q=severity:critical&limit=100"
```

A key has scopes and an expiry date of at most 365 days, and it can never do more than its owner. The complete description is an OpenAPI 3.1 document at `/api/v1/openapi.json`. Version 1 only gains fields. Each key can send 300 requests in a minute.

`/metrics` has counts in the Prometheus format: `kubehunt_findings_open`, `kubehunt_last_successful_scan_timestamp_seconds`, and `kubehunt_scan_failures_in_a_row`. It never names an object, and it needs a key when accounts are on.

## Container images

```bash
kubehunt scan image nginx:1.27
kubehunt scan image --input image.tar        # an archive from docker save
kubehunt scan cluster --images               # every image that the cluster runs
```

KubeHunt reads image layers without running or unpacking the image to disk, lists the installed packages, and matches them on your machine. Your package list is never sent to a service. For a running Pod, KubeHunt scans the exact digest that the node resolved.

- **Packages:** Alpine and Debian packages, Go binaries, npm modules, and Python distributions. RPM distributions and Ubuntu are reported as not assessed.
- **Data:** [OSV](https://osv.dev) advisories, the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and [EPSS](https://www.first.org/epss/) scores. The files are cached for 24 hours in the user cache directory.
- **Private registries:** KubeHunt uses the credentials of `docker login`. It never reads `imagePullSecrets`.
- **Offline use:** run `kubehunt db update` on a connected machine, copy the directory, and then pass `--db-dir PATH --offline`.

A listed vulnerability means that the package version is affected. It does not mean that the vulnerable code runs.

### Bill of materials

```bash
kubehunt sbom --image nginx:1.27 --format cyclonedx --output-file nginx.cdx.json
kubehunt sbom --input image.tar --format spdx
kubehunt sbom --cluster --format spdx --output-file cluster.spdx.json
```

The document is CycloneDX 1.6 or SPDX 2.3, as JSON. It names every package with its version and package URL, the digest of the image, and the version of KubeHunt. Ubuntu packages are in it too, although KubeHunt has no advisories for them.

- **Unknown content:** a layer with files that belong to no package list is marked as unknown, and the document then says that it is incomplete. The same is true for an RPM distribution, whose packages KubeHunt cannot read.
- **Same image, same document:** only the time differs. Set `SOURCE_DATE_EPOCH` to fix the time as well.
- **Vulnerabilities** are left out, because they change every day while the packages do not. Add them with `--vulnerabilities`. Each one then says if it is in the KEV catalog and what its EPSS score is, with the day of that data.

The exit status is 0 if the document is written, 2 for a wrong flag, and 3 if an image could not be read. With `--cluster`, the document names the images that are missing.

## Source code

```bash
kubehunt scan code .
kubehunt scan code . -o sarif --output-file kubehunt.sarif
```

| Content | Rules | What they find |
| --- | --- | --- |
| Go | `KSCAN-GO-*` | Request data that reaches commands, SQL, files, URLs, HTML, or redirects. Also disabled TLS verification, weak hashes, and servers without timeouts. |
| Python | `KSCAN-PY-*` | Shell and SQL string building, dynamic code, unsafe deserialization, disabled TLS verification, debug mode, and weak hashes |
| JavaScript and TypeScript | `KSCAN-JS-*` | Shell and SQL string building, dynamic code, unescaped HTML, disabled TLS verification, and weak hashes |
| Dockerfiles | `KSCAN-DF-*` | Root user, unpinned base images, unverified downloads, and credentials in build instructions |
| Any text file | `KSCAN-SEC-*` | Private keys, tokens, and possible hardcoded credentials. The value is never shown. |
| Kubernetes manifests | `KSCAN-K01-*` | The same workload rules as the cluster scan |

For Go, KubeHunt follows request data inside one function at a time. It does not follow calls between functions. Python and JavaScript rules match patterns, so their confidence is lower. To accept an issue, put `kubehunt:ignore RULE-ID` in a comment on the same line or the line before it. Reports count suppressed issues.

## Network reachability

The network map answers which workloads can connect to each other and which can be reached from outside the cluster. KubeHunt combines both sides of every connection (egress of the source and ingress of the destination), ports, named ports, namespace selectors, and `ipBlock` rules, and then adds the entry points from LoadBalancer, NodePort, `externalIPs`, and Ingress objects.

The map shows what the policies permit. It does not observe traffic, and it does not prove that the CNI enforces the policies. If NetworkPolicies cannot be read, the map is not shown, because every connection would look open.

## Risk score

The score from 0 to 100 orders the work. It never changes a severity or an exit status.

| Factor | Points |
| --- | --- |
| Severity: critical, high, medium, low, info | 70, 50, 30, 12, 3 |
| Can be reached from outside the cluster (through an Ingress controller) | 10 (7) |
| Its ServiceAccount has unrestricted permissions (can read Secrets) | 10 (7) |
| Runs a known exploited vulnerability (a vulnerability with EPSS of 10% or more) | 10 (5) |
| Is a correlated attack path (supports one) | 10 (8) |

Every report lists the factors behind each score. The formula has a version, `kubehunt-context/v1`, that changes with any point value.

## ML insights

An [Isolation Forest](https://doi.org/10.1109/ICDM.2008.17) trained on the current scan marks workloads and RBAC identities whose configuration differs from the rest of the cluster. The model runs on your machine, has a fixed seed, and gives the same result for the same cluster. It needs at least eight samples.

Insights are observations, not findings. They have no severity, they are not in SARIF, and they never change an exit status. Unusual can be correct, for example for a CNI agent.

## Reports and CI

| Format | Use |
| --- | --- |
| `-o table` | Read the result in the terminal (default) |
| `-o json` | Process the complete result. `schemaVersion` changes its major number when a field is removed or changes meaning. |
| `-o sarif` | Upload to GitHub code scanning or another SARIF 2.1.0 consumer |

| Exit status | Meaning |
| --- | --- |
| 0 | The scan worked, and nothing reached the `--fail-on` severity |
| 1 | The scan failed, or a flag is not valid |
| 2 | The scan worked, and at least one issue reached the `--fail-on` severity |

`--fail-on` counts findings, image vulnerabilities, and code issues. The report is written before the threshold is applied, so a failing job still has its report:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - run: kubehunt scan code . -o sarif --output-file kubehunt.sarif --fail-on high
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: kubehunt.sarif
```

Reports contain names of cluster resources. Treat them as sensitive data.

### Gate for pull requests

`--fail-on` counts every problem, also those that were there for years. The gate compares a scan with an accepted state, the baseline, and blocks only what your policy says:

```bash
kubehunt scan code . -o json --output-file current.json
kubehunt gate --baseline baseline.json --current current.json --policy gate.yaml
```

The baseline is the JSON report of another scan, or the smaller file that `kubehunt baseline create --from report.json --out baseline.json` writes. A problem keeps its identity when lines move, so code that is added above it does not make it new.

```yaml
# gate.yaml
version: 1
mode: enforce            # observe never fails, and says what it would block
rules:
  - name: No new serious problem
    new_only: true
    severity: high       # this severity and everything above
  - name: Nothing that attackers already use
    query: exploited:yes # the search language of the console
exceptions:
  - id: KSCAN-K01-001
    resource: DaemonSet/monitoring/node-agent
    reason: The agent needs the host, see SEC-142
    expires: 2027-03-31
accepted_gaps:
  - area: image:registry.example.com/legacy/*
    reason: Red Hat images, which KubeHunt cannot read
    expires: 2027-03-31
```

- **Exceptions** need a reason and an end date. The gate warns in the last 14 days, and fails after the end.
- **A gap is not a pass.** If the scan could not check something, or if there is no baseline for `new_only`, the gate says so and ends with status 3. `accepted_gaps` lets a known gap through until its end.

| Exit status | Meaning |
| --- | --- |
| 0 | Nothing is blocked, or the mode is `observe` |
| 1 | The policy blocks something, or an exception is over |
| 2 | A flag, the policy, or a file is wrong |
| 3 | The result is incomplete |

`-o` writes `text`, `json`, `sarif`, or `markdown`. In GitHub Actions the decision also goes into the job summary, so the gate needs no permission to write comments. This job scans the target branch and the pull request, and compares them:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: {path: change}
      - uses: actions/checkout@v7
        with: {path: target, ref: "${{ github.base_ref }}"}
      # Install KubeHunt here.
      - run: kubehunt scan code target -o json --output-file target.json
      - run: kubehunt scan code change -o json --output-file change.json
      # The policy comes from the target branch, so a change cannot loosen it.
      - run: kubehunt gate --baseline target.json --current change.json --policy target/gate.yaml
```

### Multi-model AI Workflows

Open **AI Workflows** at `/workflows` to build a visual analysis pipeline. Add
blocks by dragging or clicking, move their headers, and use **From → To → Connect**
to wire them together. The **Multi-model example** starts with finding selection,
two independent model branches, comparison, human approval, verification and a report.

Choose findings from the loaded scan, configure each model's OpenAI-compatible
endpoint and instructions, and enter its run-only API key under the matching
credential reference. Review every provider and explicitly consent before running.
Track step status and outputs, approve waiting gates, cancel a run, or download
workflow definitions and separate analysis reports. Keys are not included in exports.

Workflows are bounded to 24 nodes, eight model calls, two concurrent steps and a
three-minute deadline. Models receive at most 24 KiB of input per call; filter or
select fewer findings if the input is too large. There are no automatic retries.
Definitions and the latest run are not automatically persisted across restarts.
Model agreement is not proof: AI hypotheses never change deterministic findings
or CI outcomes. Kubernetes verification checks supported configuration relationships,
not exploitability.

The console includes the same findings and terminal output as `scan cluster`. When correlation produces an evidence-backed attack path, it also renders the directed path as a graph. No graph is shown as a successful result: an empty attack-path section means the scanner did not have every required supported relationship for a correlation.

### Optional AI-assisted attack paths

Open **Attack paths** in the navigation (or `/attack-paths`) for all deterministic and AI-assisted diagrams, generation and verification. Findings, inventory and terminal output have their own pages.

Each AI path has a **Verify** button. It performs a fresh read-only scan using the dashboard context and namespace scope, then checks exact resource relationships and supported native RBAC claims. Results show per-step evidence and a verification timestamp. `CONFIGURATION_SUPPORTED` confirms the step relationships; the AI narrative, assumptions and exploitability remain unverified. Unrecognized claims and incomplete references are `NOT_ASSESSED`; absent confirmed relationships are `NOT_OBSERVED`. Verification requires no AI key or provider request.

Deterministic attack paths also have a **Verify** button with green, amber, and red results. Full verification requires the same path to be emitted again by the fresh scan's correlation rule, including its supporting security conditions. Surviving relationships alone produce only partial verification. All checks remain read-only and results update automatically.

The dashboard can optionally submit the completed terminal output to an OpenAI-compatible API, including OpenAI, Ollama, or LM Studio. Enter the API base URL (for example, `https://api.openai.com/v1` or `http://127.0.0.1:11434/v1`), model, and a per-request API key, then explicitly confirm the data-egress notice.

The API key is used once and is not saved. AI output is shown separately from KubeHunt's evidence-backed graph correlations as an **AI-assisted, unverified hypothesis**. It cannot change findings, severities, OWASP mappings, coverage, risk scores, or exit status. Review the terminal output carefully before sending it to a third-party provider because it can include Kubernetes object names, namespaces, RBAC relationships, and other sensitive metadata.

For predictable response time and provider request limits, AI analysis sends a 12 KiB bounded view made only from terminal output: inventory plus short Critical/High-prioritized finding excerpts. The excerpts retain evidence and relationship facts, not lengthy description/remediation prose. It requests at most three concise paths, uses an 800-token completion budget, and times out after 20 seconds.

### Example output

```text
Cluster: docker-desktop
Context: docker-desktop
Server: kubernetes.docker.internal
Namespace scope: all namespaces

Pods                 20
Deployments          10
...

Findings: 1

HIGH KSCAN-K01-001
OWASP K01:2025 - Insecure Workload Configurations

Resource:
Deployment/payment-api

Namespace:
production

Evidence:
container "api": securityContext.privileged=true

Description:
A container is explicitly configured to run in privileged mode.

Remediation:
Set securityContext.privileged to false and grant only the narrowly required permissions.
```

Actual counts and findings depend on the selected cluster and the permissions of the kubeconfig identity.

## CLI reference

```text
kubehunt scan cluster [flags]
kubehunt scan image [REFERENCE...] [flags]
kubehunt scan code [PATH] [flags]
kubehunt sbom (--image REFERENCE | --input ARCHIVE | --cluster) [--format cyclonedx|spdx] [flags]
kubehunt baseline create --from REPORT [--out FILE]
kubehunt gate --current REPORT --policy FILE [--baseline FILE] [flags]
kubehunt serve [flags]
kubehunt mcp [--data PATH]
kubehunt rules test PATH
kubehunt user create NAME --role ROLE
kubehunt audit verify
kubehunt audit-log analyze FILE... [--format json]
kubehunt audit-log policy
kubehunt db update [flags]
kubehunt version
```

`scan cluster` flags:

| Flag | Short | Description |
| --- | --- | --- |
| `--context <name>` | | Use the named kubeconfig context. Defaults to the current context. |
| `--kubeconfig <path>` | | Use an explicit kubeconfig file. |
| `--namespace <name>` | `-n` | Limit namespaced resources to one or more namespaces. Repeat or comma-separate the flag. |
| `--allow-exec-credential` | | Permit trusted kubeconfig exec/auth-provider credentials. Disabled by default. |
| `--allow-partial` | | Continue when some resource kinds cannot be read, and report the affected checks as not assessed. |
| `--images` | | Also scan the images that workloads run. |
| `--code <path>` | | Also scan this source code directory. |
| `--rules <path>` | | Also run the rules that your organization wrote in this folder or file. Every one of them needs tests that succeed. |
| `--db-dir <path>` | | Use this vulnerability database directory. |
| `--offline` | | Use the local vulnerability database without downloading updates. |
| `--ignore-unfixed` | | Hide vulnerabilities that have no fixed version. The report counts them. |
| `--output <format>` | `-o` | Write `table`, `json`, or `sarif`. |
| `--output-file <path>` | | Write the report to a file. |
| `--fail-on <severity>` | | Exit with status 2 when an issue is `low`, `medium`, `high`, or `critical`, or more severe. |
| `--help` | `-h` | Show command help. |

Namespace filtering applies to namespaced resources. Cluster-scoped resources such as ClusterRoles and ClusterRoleBindings are still collected because effective RBAC analysis depends on them.

`sbom` accepts the cluster and database flags, `--vulnerabilities`, and `--output-file`. `gate` accepts `-o text`, `json`, `sarif`, or `markdown`, `--output-file`, and `--summary-file`.

`scan image` accepts the database and report flags, and `--input <archive>`. `scan code` accepts the report flags.

`serve` accepts the same flags as `scan cluster`, except `--rules` and the report flags, and these:

| Flag | Description |
| --- | --- |
| `--listen <address>` | Address of the console. Defaults to `127.0.0.1:8080`. |
| `--context <name>` | Repeat it to scan more than one cluster. |
| `--config <path>` | Read the clusters from a YAML file. |
| `--audit-log <path>` | Look for signs of an attack in this audit log of the API server. With several clusters, repeat it as `CONTEXT=PATH`. |
| `--schedule <text>`, `--timezone <name>` | Repeat the scans, and show dates in this time zone. |
| `--data <path>`, `--ephemeral` | Where to keep the history, or keep it in memory only. |
| `--auth` | Ask people to sign in. |
| `--tls-cert <path>`, `--tls-key <path>` | Serve HTTPS. |
| `--external-url <url>` | The address that people open. |
| `--oidc-issuer`, `--oidc-client-id`, `--oidc-client-secret` | The OpenID Connect provider. |
| `--oidc-groups-claim`, `--oidc-group-role`, `--oidc-name` | Where to find groups, their roles, and the label of the button. |
| `--no-password-sign-in` | Accept only single sign-on. |
| `--notify-internal <host or network>` | Allow notifications, connections, and the assistant to reach a target inside your network. Repeat it for more. |
| `--chromium <path>` | Chromium or Chrome browser that turns scheduled reports into PDF files. |
| `--export-dir <path>` | Directory in which connections may write findings as JSON lines. Without it, no connection writes a file. |
| `--notify-secrets <path>` | Directory of the secret files that channels and connections can name. Defaults to `/etc/kubehunt/secrets`. |

### Managed-cluster credentials

Some kubeconfigs for EKS, GKE, AKS, and other managed clusters execute a local credential helper. Because a kubeconfig can execute code, KubeHunt rejects exec and legacy auth-provider credentials by default.

Use the opt-in only after inspecting and trusting the kubeconfig and its configured executable:

```bash
kubehunt scan cluster --context my-managed-cluster --allow-exec-credential
```

## Collected resources

KubeHunt currently collects and normalizes:

| Scope | Resources |
| --- | --- |
| Cluster-scoped | Namespaces, ClusterRoles, ClusterRoleBindings, ValidatingAdmissionPolicies, ValidatingAdmissionPolicyBindings, ValidatingWebhookConfigurations |
| Namespaced | Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, Services, Ingresses, ServiceAccounts, Roles, RoleBindings, NetworkPolicies |

Secret objects and Secret values are not collected. The normalized model can contain Secret *references* exposed by container environment configuration, workload volumes, or ServiceAccount metadata, but not Secret payloads or inline environment values.

## Security checks

### OWASP K01:2025 — Insecure Workload Configurations

K01 rules inspect Pods and the Pod templates of Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, and CronJobs. Regular, init, and ephemeral containers are evaluated. A Pod or controller that another collected controller manages is reported once, on its owner.

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K01-001` | Privileged container | High |
| `KSCAN-K01-002` | Container explicitly running as UID 0 | High |
| `KSCAN-K01-003` | Privilege escalation enabled or unset where Kubernetes defaults it to enabled | High |
| `KSCAN-K01-004` | Explicitly added dangerous Linux capabilities | High |
| `KSCAN-K01-005` | Host PID namespace enabled | High |
| `KSCAN-K01-006` | Host IPC namespace enabled | High |
| `KSCAN-K01-007` | Host network namespace enabled | High |
| `KSCAN-K01-008` | Sensitive hostPath mounted by a container | High |
| `KSCAN-K01-009` | Seccomp explicitly set to `Unconfined` | Medium |
| `KSCAN-K01-010` | Writable root filesystem, including the Kubernetes default when unset | Medium |
| `KSCAN-K01-011` | NET_RAW capability not dropped | Low |
| `KSCAN-K01-012` | Windows HostProcess container | High |
| `KSCAN-K01-013` | Host port used by a container | Medium |
| `KSCAN-K01-014` | Workload in the `default` namespace | Low |

KubeHunt does not treat every missing field as insecure. A missing value is reported only where Kubernetes runtime/default semantics justify the conclusion. For example, an unset `privileged` field is not reported as privileged, while an unset `readOnlyRootFilesystem` field results in a writable root filesystem.

### OWASP K02:2025 — Overly Permissive Authorization Configurations

K02 analysis resolves effective native Kubernetes RBAC relationships:

```text
Subject -> RoleBinding/ClusterRoleBinding -> Role/ClusterRole -> Permission
```

It preserves namespace scope, resolves ClusterRole aggregation, accounts for subject type and privilege-escalation potential, and adjusts severity instead of treating every broad permission as Critical.

| Rule | Detection |
| --- | --- |
| `KSCAN-K02-001` | Effective cluster-admin binding |
| `KSCAN-K02-002` | Broad wildcard verb, resource, or API group permission |
| `KSCAN-K02-003` | Secret `get`, `list`, `watch`, or wildcard access |
| `KSCAN-K02-004` | Pod exec permission |
| `KSCAN-K02-005` | Pod attach permission |
| `KSCAN-K02-006` | Pod creation permission |
| `KSCAN-K02-007` | ServiceAccount token creation permission |
| `KSCAN-K02-008` | RBAC `bind` permission |
| `KSCAN-K02-009` | RBAC `escalate` permission |
| `KSCAN-K02-010` | Identity impersonation permission |
| `KSCAN-K02-011` | Role, ClusterRole, RoleBinding, or ClusterRoleBinding modification |
| `KSCAN-K02-012` | Binding for `system:masters` that Kubernetes did not create |
| `KSCAN-K02-013` | PersistentVolume creation permission |
| `KSCAN-K02-014` | Access to the `nodes/proxy` subresource |
| `KSCAN-K02-015` | Approval of certificate signing requests |
| `KSCAN-K02-016` | Modification of admission webhook configurations |

K02 covers native RBAC objects visible to the scanner. It cannot determine external identity-provider group membership, webhook/ABAC authorization, cloud IAM mappings, business necessity, or time-bound access.

`KSCAN-K02-003` is primarily mapped to K02 because authorization is the defect and also related to K03 because the grant can expose Secret contents.

### OWASP K03:2025 — Secrets Management Failures

K03 checks use only references in Pod and workload configuration. KubeHunt never requests the referenced Secret object and never stores or reports its value.

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K03-001` | A regular, init, or ephemeral container injects one Secret key through an environment variable | Medium |
| `KSCAN-K03-002` | A regular, init, or ephemeral container injects every key from a Secret through `envFrom.secretRef` | High |

These findings identify credential exposure through process environment state, where debug output or application logging can disclose values. They do not claim that a value has been logged, read, or compromised. Mounted Secret files are not reported by these rules because file-based delivery is the preferred Kubernetes alternative when configured carefully.

K03 cannot currently assess Secret contents, image layers, source repositories, application logs, etcd encryption, rotation history, external secret stores, or long-lived Secret metadata.

### OWASP K04:2025 — Lack Of Cluster Level Policy Enforcement

K04 reports explicit non-enforcing or fail-open admission configuration:

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K04-001` | Namespace explicitly sets `pod-security.kubernetes.io/enforce=privileged` | Medium |
| `KSCAN-K04-002` | ValidatingAdmissionPolicyBinding uses Audit/Warn without `Deny` | Medium |
| `KSCAN-K04-003` | ValidatingAdmissionPolicy explicitly sets `failurePolicy=Ignore` | Medium |
| `KSCAN-K04-004` | Validating admission webhook explicitly sets `failurePolicy=Ignore` | Medium |

An absent Pod Security Admission label is not automatically a finding because the API server may define cluster-wide defaults that are not visible through ordinary resource collection. Likewise, the absence of a VAP or webhook does not prove that no policy engine exists. K04 results therefore remain partial and do not claim complete policy coverage.

### OWASP K05:2025 — Missing Network Segmentation Controls

K05 evaluates native Kubernetes NetworkPolicy intent independently for ingress and egress. NetworkPolicies are additive, and a Pod is isolated in a direction only when at least one policy selects it and includes that effective policy type.

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K05-001` | Active, non-host-network Pod has no ingress-isolating NetworkPolicy | Medium |
| `KSCAN-K05-002` | Active, non-host-network Pod has no egress-isolating NetworkPolicy | Medium |
| `KSCAN-K05-003` | Ingress rule omits `from`, allowing its ports from all sources | Medium |
| `KSCAN-K05-004` | Egress rule omits `to`, allowing its ports to all destinations | Medium |

Empty selectors, match expressions, omitted `policyTypes`, and direction-specific isolation are evaluated explicitly. Succeeded and Failed Pods are excluded. Host-network workloads retain the K01 host-network finding with K05 as a related mapping because CNI treatment of host-network traffic is not portable.

K05 describes native NetworkPolicy configuration intent. KubeHunt does not verify that the installed CNI enforces those policies, nor does it observe runtime flows, node firewalls, service-mesh controls, cloud networking, or vendor policy CRDs.

### OWASP K06:2025 — Overly Exposed Kubernetes Components

K06 emits bounded potential-exposure indicators:

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K06-001` | Service type is `LoadBalancer` | Low |
| `KSCAN-K06-002` | Service type is `NodePort` | Low |
| `KSCAN-K06-003` | Service declares `externalIPs` | Low |
| `KSCAN-K06-004` | Ingress declares at least one Service backend route | Low |
| `KSCAN-K06-005` | Selected API endpoint uses a non-private literal IP address | Medium |

These findings do not claim that a Service, Ingress, or API endpoint is reachable from the Internet. KubeHunt does not resolve endpoint hostnames, probe routes, verify that an Ingress controller exists, or inspect cloud firewalls and authorized-network settings. Kubelet and etcd exposure are not assessed by the current inventory.

### OWASP K07:2025 — Misconfigured And Vulnerable Cluster Components

K07 recognizes kube-apiserver, kubelet, and etcd containers by an exact container name, image basename, or executable basename. It retains only a small allowlist of security-relevant flag values in the normalized state; raw command arrays, arguments, and non-allowlisted flags are discarded.

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K07-001` | kube-apiserver explicitly includes `AlwaysAllow` authorization | Critical |
| `KSCAN-K07-002` | kube-apiserver explicitly sets `anonymous-auth=true` | Medium |
| `KSCAN-K07-003` | kubelet explicitly sets `authorization-mode=AlwaysAllow` | High |
| `KSCAN-K07-004` | kubelet explicitly enables a positive `read-only-port` | High |
| `KSCAN-K07-005` | etcd explicitly sets `client-cert-auth=false` | High |

Only unambiguous, explicit insecure values trigger. Duplicate allowlisted flags are discarded instead of assuming replacement or accumulation semantics. Missing flags do not produce findings because configuration files, distribution defaults, or managed control-plane settings may not be visible in Pod specifications. K07 remains partial: KubeHunt does not collect Nodes or host configuration, identify every component deployment method, or match component versions with advisories. Use `--images` to find known vulnerabilities in the images themselves.

### OWASP K08:2025 — Cluster to Cloud Lateral Movement

K08 reports bounded Kubernetes-side indicators, not proof that cloud access or lateral movement is possible:

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K08-001` | Workload uses a ServiceAccount with a recognized AWS, GCP, or Azure workload-identity annotation | Info |
| `KSCAN-K08-002` | Egress NetworkPolicy permits TCP/80 to a known cloud metadata endpoint | Medium |
| `KSCAN-K08-003` | Host-network workload uses a cloud-mapped ServiceAccount | Medium |
| `KSCAN-K08-004` | Cloud credential-shaped environment variable is sourced from a Secret reference | Medium |

Cloud annotation values are not copied into finding evidence, and Secret values are never requested. NetworkPolicy analysis honors `ipBlock.except` and port constraints, but it cannot prove CNI enforcement or metadata reachability. KubeHunt does not inspect cloud IAM policies, node roles, external identity federation, IMDS configuration, credential lifetime, or runtime use; K08 coverage therefore remains partial.

### OWASP K09:2025 — Broken Authentication Mechanisms

K09 evaluates Kubernetes-side authentication and credential exposure evidence:

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K09-001` | `system:unauthenticated` or `system:anonymous` receives effective RBAC permissions beyond reviewed GET-only health/version endpoints | Medium, adjusted by scope and permission impact |
| `KSCAN-K09-002` | Workload using the `default` ServiceAccount has API credential automount effectively enabled | Medium |
| `KSCAN-K09-003` | Recognized kubelet container explicitly sets `anonymous-auth=true` | High |

The existing API-server anonymous-auth finding, `KSCAN-K07-002`, now has K09 as a related mapping instead of producing a duplicate finding. Default ServiceAccount evaluation applies Pod-level precedence over the collected ServiceAccount setting and only uses Kubernetes' default-true behavior when enough state is present to resolve it.

KubeHunt cannot evaluate complete API-server AuthenticationConfiguration, OIDC or webhook authenticators, MFA and IdP policy, client-certificate revocation or lifetime, issued-token lifetime, or long-lived manually created ServiceAccount token Secrets. K09 coverage remains partial.

### OWASP K10:2025 — Inadequate Logging And Monitoring

K10 reports only explicit audit configuration visible on recognized kube-apiserver containers:

| Rule | Detection | Default severity |
| --- | --- | --- |
| `KSCAN-K10-001` | `audit-policy-file` is explicitly empty | High |
| `KSCAN-K10-002` | Local `audit-log-path` is explicitly empty | Low |

Audit paths are reduced to `empty` or `configured`; filesystem paths are not retained. Missing flags are not findings because image defaults, wrapper commands, managed control planes, or other configuration may be invisible. An empty local log path does not prove that an audit webhook is absent.

KubeHunt cannot inspect audit policy contents, audit events, webhook delivery, retention, tamper resistance, node/workload log collection, SIEM ingestion, alerting, or incident response. It does not infer monitoring effectiveness from logging DaemonSet names or images. K10 coverage remains partial.

## Attack-path correlation

KubeHunt builds an in-memory directed graph from observed Kubernetes resources. Nodes use stable identifiers; edges have semantic types, confidence, scope, and supporting evidence. No external graph database is required.

| Correlation | Status | Meaning |
| --- | --- | --- |
| `KSCAN-PATH-001` | Active | Potential exposure -> privileged workload -> ServiceAccount -> excessive RBAC -> Secret read. It requires a K06 potential-exposure finding and confirmed evidence for every graph relationship. |
| `KSCAN-PATH-002` | Active | Workload -> ServiceAccount -> effective, unconstrained Pod creation permission -> privileged workload creation opportunity. |
| `KSCAN-PATH-003` | Active | ServiceAccount -> effective RoleBinding/ClusterRoleBinding update or patch permission -> privilege-escalation opportunity. |

Correlations are configuration-based attack-path hypotheses, not proof of exploitation. KubeHunt emits a path only when every required graph edge is confirmed and carries evidence. It does not claim that admission policy would accept a malicious workload, that an endpoint is reachable from the Internet, or that a permission has been exercised.

## Required Kubernetes permissions

KubeHunt only needs `get` and `list` access to its current inventory. It does not need Secret access, write verbs, impersonation, exec, attach, proxy, port-forward, or ServiceAccount token creation.

An administrator can use a role similar to the following and bind it to the user, group, or ServiceAccount represented by the scanner's kubeconfig:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kubehunt-reader
rules:
  - apiGroups: [""]
    resources:
      - namespaces
      - pods
      - services
      - serviceaccounts
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources:
      - deployments
      - statefulsets
      - daemonsets
      - replicasets
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources:
      - jobs
      - cronjobs
    verbs: ["get", "list"]
  - apiGroups: ["networking.k8s.io"]
    resources:
      - ingresses
      - networkpolicies
    verbs: ["get", "list"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources:
      - roles
      - clusterroles
      - rolebindings
      - clusterrolebindings
    verbs: ["get", "list"]
  - apiGroups: ["admissionregistration.k8s.io"]
    resources:
      - validatingadmissionpolicies
      - validatingadmissionpolicybindings
      - validatingwebhookconfigurations
    verbs: ["get", "list"]
```

Example binding template for an existing user:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kubehunt-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kubehunt-reader
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: REPLACE_WITH_KUBECONFIG_USERNAME
```

Creating RBAC objects changes the cluster and requires administrator approval. Review the manifests, replace the subject, and follow your organization's access process. The scanner itself never creates these objects or requests broader permissions.

Check access before scanning:

```bash
kubectl auth can-i list pods --all-namespaces
kubectl auth can-i list clusterroles
kubectl auth can-i list clusterrolebindings
kubectl auth can-i list validatingadmissionpolicies.admissionregistration.k8s.io
kubectl auth can-i list validatingwebhookconfigurations.admissionregistration.k8s.io
```

A role from an earlier version without ReplicaSets, Jobs, and CronJobs keeps working, and the report names the kinds that it could not read. If any other kind cannot be read, the scan stops with an incomplete-inventory error. With `--allow-partial` it continues, and the checks that need the missing data are reported as not assessed. A denied list is never read as an empty, secure result.

## Security model

- **Read-only API guard:** the Kubernetes transport accepts only HTTP `GET` and `HEAD`.
- **Dangerous subresource blocking:** Pod exec/attach/proxy/port-forward, node/service proxy, and ServiceAccount token subresources are rejected even when accessed with a read-shaped request.
- **TLS required:** cluster API URLs must use HTTPS, and kubeconfigs using `insecure-skip-tls-verify` are rejected.
- **No credential persistence:** KubeHunt uses client-go's kubeconfig loading and does not write credentials.
- **No Secret collection:** Secret objects and values do not enter the current inventory.
- **No active exploitation:** KubeHunt reads configuration; it does not execute commands in workloads, probe services, mint tokens, or mutate resources.
- **No probabilistic adjudication:** rules and correlations are deterministic. ML insights and optional AI analysis stay separate, and they never decide findings, severity, or exit status.
- **Outgoing connections:** the cluster scan connects only to the Kubernetes API. `--images` also connects to registries and downloads public advisory data. AI analysis connects to the provider that you enter, and the assistant to the one that an administrator set up, both only after you agree. Single sign-on connects to your identity provider. Notifications connect to the channels that an administrator adds.
- **Safe kubeconfig default:** local credential plugins require an explicit trust opt-in.
- **Web boundary:** the console listens only on loopback unless accounts and HTTPS are on. Every address names the permission that it needs, and an address without one is refused. The console disables browser caching, escapes text from the cluster, sends a strict content security policy, and protects every change with a token and an origin check.
- **Private history:** the database holds names and settings of cluster objects, but no Secret values and no cluster credentials. Passwords are stored as Argon2id hashes, and sessions and API keys as SHA-256 hashes.

Kubernetes resource names, labels, annotations, user names, group names, and server hostnames can still be sensitive. Review and redact terminal output before sharing it publicly.

## Architecture

<a href=".github/diagrams/application-architecture.png"><img alt="Data sources feed the scan pipeline and the signals, both are saved in the SQLite history, and the console, alerts, connections, assistant, and MCP server read from it" src=".github/diagrams/application-architecture.png"></a>

The steps of a scan, in order:

```text
CLI
  -> kubeconfig + guarded client-go client
  -> Kubernetes collectors
  -> normalized ClusterState
  -> deterministic K01-K10 rule engine and coverage
  -> relationship graph and attack-path correlator
  -> rules of the organization in CEL
  -> network reachability graph
  -> optional image and source code scanners
  -> risk score and ML insights
  -> terminal, JSON, or SARIF report, or history, analytics, and web console
```

The main boundaries are kept separate:

- Collectors perform Kubernetes I/O and normalization.
- Rules operate only on normalized cluster state.
- The RBAC model calculates reusable effective permissions.
- The graph models resource and identity relationships.
- Correlation emits ordinary findings supported by graph evidence.
- Reporting formats already-computed results and never queries the cluster.

### Scan of an EKS cluster

For an EKS cluster, KubeHunt also reads the settings in AWS. The names in the picture are from an example cluster.

<a href=".github/diagrams/eks-scan.png"><img alt="Seven steps of an EKS scan, from the AWS identity to the saved result, with the AWS services that each step reads" src=".github/diagrams/eks-scan.png"></a>

### Example deployment on AWS

KubeHunt runs on one EC2 instance without inbound rules. You open the console through an AWS Systems Manager tunnel, and it scans a local k3s cluster and an EKS cluster. The EKS cluster runs [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat), which is vulnerable on purpose.

<a href=".github/diagrams/aws-environment.png"><img alt="A browser reaches KubeHunt on EC2 through Systems Manager, and KubeHunt reads a k3s cluster and an EKS cluster" src=".github/diagrams/aws-environment.png"></a>

The sources of the diagrams are in [`.github/diagrams`](.github/diagrams). Open the `.drawio` files with [draw.io](https://app.diagrams.net) to change them.

## OWASP coverage and project status

KubeHunt is mapped to OWASP Kubernetes Top 10:2025; it is not “OWASP compliant,” certified, or endorsed by OWASP.

| Category | Current status |
| --- | --- |
| K01 Insecure Workload Configurations | Implemented for Pods and all built-in workload controllers, including regular, init, and ephemeral containers. |
| K02 Overly Permissive Authorization Configurations | Implemented for visible native Kubernetes RBAC; external authorizers and identity membership remain out of scope. |
| K03 Secrets Management Failures | Partially implemented for Secret-to-environment references and related native RBAC exposure; Secret values, storage, rotation, and logs are not assessed. `scan code` finds credentials in source files. |
| K04 Lack of Cluster Level Policy Enforcement | Partially implemented for explicit PSA privileged enforcement, non-denying VAP bindings, and fail-open VAP/webhook settings; cluster defaults and policy-engine CRDs are not assessed. |
| K05 Missing Network Segmentation Controls | Partially implemented for native per-Pod NetworkPolicy intent; CNI enforcement, runtime flows, vendor policy CRDs, and non-Kubernetes network controls are not assessed. |
| K06 Overly Exposed Kubernetes Components | Partially implemented with potential exposure indicators for Services, Ingresses, and literal API endpoint IPs; Internet reachability, source restrictions, kubelet, and etcd exposure are not assessed. |
| K07 Misconfigured and Vulnerable Cluster Components | Partially implemented for explicit insecure flags visible on recognized kube-apiserver, kubelet, and etcd Pod/container specifications; host configuration, managed components, component versions, and patch state are not assessed. |
| K08 Cluster to Cloud Lateral Movement | Partially implemented for recognized ServiceAccount cloud-identity annotations, explicit metadata-endpoint egress intent, host-network identity combinations, and cloud credential-shaped Secret environment references; effective IAM and reachability are not assessed. |
| K09 Broken Authentication Mechanisms | Partially implemented for anonymous native RBAC, default ServiceAccount credential automount, and explicit kubelet/API-server anonymous-auth evidence; external identity, MFA, certificate and token lifecycle remain unassessed. |
| K10 Inadequate Logging and Monitoring | Partially implemented for explicit visible kube-apiserver audit policy and local log settings; policy contents, alternate delivery, retention, node/workload logs, alerting, and response remain unassessed. |

Each scan reports this coverage for the data that it could read. The absence of findings in a partial or not assessed category is not a pass.

### Current limitations

- Image scanning does not support RPM distributions, Ubuntu, Java archives, Rust, or Windows images. These images are reported as not assessed.
- Source code analysis does not follow data between functions, so a result without issues is not proof of safety.
- Secret metadata collection is not implemented, and Secret values are intentionally excluded.
- K03 does not scan literal environment values because retaining or reporting possible credentials would violate the default data-minimization boundary.
- K04 cannot prove complete cluster-wide policy coverage from Namespace labels and native admission objects alone.
- K05 and the network map model native NetworkPolicy intent. They cannot verify CNI enforcement or observed traffic.
- K06 reports potential exposure from explicit configuration and does not claim Internet accessibility.
- K07 observes only explicit allowlisted flags on recognized component containers; hidden configuration, host processes, component versions, patch state, and vulnerability status remain unknown.
- K08 reports Kubernetes-side cloud trust and credential-path indicators; it cannot determine effective cloud permissions, metadata reachability, credential validity, or lateral movement.
- K09 cannot establish the cluster's complete authentication posture from kubeconfig and native API resources; external identity and credential lifecycle remain unknown.
- K10 observes only explicit allowlisted audit flags on recognized kube-apiserver containers and cannot validate an end-to-end logging or monitoring pipeline.
- API-server admission defaults, runtime behavior, cloud networking, CNI enforcement, control-plane configuration beyond the selected endpoint, node configuration, audit pipelines, and verified Internet reachability are not visible.
- A tested Kubernetes version compatibility matrix has not yet been published.

## Testing with a local cluster

[kind](https://kind.sigs.k8s.io/docs/user/quick-start/) is a convenient way to create an isolated local Kubernetes cluster:

```bash
kind create cluster --name kubehunt-lab
kubehunt scan cluster --context kind-kubehunt-lab
```

For security-rule testing, [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) provides intentionally vulnerable Kubernetes workloads and supports kind-based labs. Run vulnerable environments only on an isolated local system; do not expose them to untrusted networks or deploy them in production.

Kubernetes Goat is a separate project. Its scenarios do not guarantee coverage of every KubeHunt rule, so purpose-built test manifests may still be needed for individual positive and negative cases.

## Troubleshooting

### `context does not exist`

The value passed to `--context` must be a kubeconfig context name, not a Docker container name or arbitrary cluster label.

```bash
kubectl config get-contexts
kubehunt scan cluster --context <EXACT_CONTEXT_NAME>
```

For example, Docker Desktop commonly uses `docker-desktop`, while a kind cluster named `kubehunt-lab` commonly uses `kind-kubehunt-lab`.

### `exec and auth-provider credentials are disabled by default`

Inspect the kubeconfig and its credential command. If you trust both, repeat the scan with `--allow-exec-credential`.

### `insecure-skip-tls-verify is not allowed`

Configure the kubeconfig with the cluster's trusted certificate authority. KubeHunt intentionally has no flag to bypass TLS verification.

### `cluster inventory is incomplete: ... forbidden`

The kubeconfig identity is missing `get` or `list` access for at least one collected resource. Compare its access with [Required Kubernetes permissions](#required-kubernetes-permissions), or use `--allow-partial` to scan what the identity can read. KubeHunt will not request or create additional privileges automatically.

### `kubehunt: command not found`

Add the Go binary directory reported by `go env GOPATH` to your `PATH`, or run the locally built executable using its full path.

## Development

Clone the repository and run the required checks:

```bash
git clone https://github.com/sametsenturka/kubehunt.git
cd kubehunt
go test ./...
go vet ./...
go build ./cmd/kubehunt
```

Continuous integration runs these checks on Linux, macOS, and Windows, and it scans the repository with KubeHunt. To publish a release, push a tag such as `v0.1.0`. The release workflow tests, builds, attests, and publishes the archives. `scripts/build-release.sh v0.1.0` builds the same archives locally.

Format changed Go files with `gofmt` before committing. Unit tests use Kubernetes API objects and fake clients; they do not require a live cluster.

Contributions should preserve these project rules:

- Keep collection, detection, graph analysis, risk, and reporting separate.
- Add positive, negative, and relevant edge-case tests for every security rule.
- Never read or log Secret values.
- Never add active exploitation behavior.
- Never describe inferred exposure or an attack path as proven exploitability.
- Keep OWASP mappings in rule metadata.
- Keep findings deterministic and evidence-backed.

Open bugs and feature proposals in [GitHub Issues](https://github.com/sametsenturka/kubehunt/issues). Never attach kubeconfigs, credentials, tokens, Secret values, or unredacted sensitive cluster output to a public issue.

## Roadmap

Near-term work includes:

- Broader control-plane, kubelet, etcd, CNI, cloud-provider, authentication, and observability visibility for deeper K05-K10 coverage.
- Safe Secret metadata collection without Secret payloads.
- RPM, Ubuntu, and Java support for image scanning.
- A Kubernetes compatibility matrix and integration-test environments.

## License

A project-level license has not yet been added. Until a license is published, do not assume that the public repository grants permission to use, modify, or redistribute the software. This should be resolved before the first public release.

## Disclaimer

KubeHunt reports configuration risks visible through the Kubernetes API at scan time. It is not a penetration test, proof of compromise, complete authorization audit, runtime monitor, or guarantee of cluster security. Always review findings in the context of admission controls, workload behavior, identity systems, networking, and organizational policy.

OWASP and the OWASP Kubernetes Top 10 are trademarks and projects of the OWASP Foundation. KubeHunt is an independent project and is not affiliated with or endorsed by OWASP.
