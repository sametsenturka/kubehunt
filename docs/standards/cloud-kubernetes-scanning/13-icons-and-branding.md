# 13 — Icon, Logo, and Branding Implementation Standard

**Scope:** KubeHunt's SVG icon sprite conventions and new cloud/K8s/IAM/severity/status icons; official Kubernetes resource icons and mapping table; AWS/Google Cloud/Microsoft Azure icon and logo legal boundaries (critical click-wrap rules); brand color tokens and dark-theme rendering; and mandatory trademark & non-affiliation notices on pages and exported reports.

**Verified baseline (`origin/main` `b010c15`):**
- `internal/web/static/icons.svg` is an external `<svg xmlns="http://www.w3.org/2000/svg">` sprite containing **59 unprefixed `<symbol>`** entries with `viewBox="0 0 16 16"` and stroke-only `<path>`/`<circle>` geometry (no hardcoded fills/strokes inside `<symbol>`).
- Icon partial in `templates/sidebar.html`: `{{define "icon"}}<svg class="icon" aria-hidden="true" viewBox="0 0 16 16"><use href="/static/icons.svg#{{.}}"></use></svg>{{end}}`.
- `.icon` CSS in `app.css`: `width: 16px; height: 16px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round`.
- Brand files present: `static/kubernetes-mark.svg` (official 7-spoke Kubernetes mark — **never recolor**) and `static/kubehunt-logo.png` (sidebar brand tile on `#6236c9`).

---

## 1. Existing 59 sprite IDs — reserved, never redefined with different meanings

Never reuse or shadow these IDs:
`menu, theme, overview, findings, paths, coverage, network, vulnerabilities, code, insights, workflows, inventory, terminal, clusters, down, search, users, info, more, star, edit, clock, add, empty, dashboards, signals, changes, scans, schedules, keys, audit, retention, columns, link, inbox, automation, targets, assistant, assistant-settings, cases, monitors, integrations, channels, compliance, attack, rules, frameworks, reports, mute, pause, check, late, up, keyboard, delivery, catalog, teams, ownership, asset-risk`.

Rule for new symbols: **prefixed, hyphenated, lowercase IDs** (`cloud-*`, `k8s-*`, `iam-*`, `sev-*`, `status-*`) so a new cloud icon can never collide with a generic future UI verb icon (`cloud-*` prefix guarantees uniqueness). A Go test `TestIconSpriteIDsUniqueAndPrefixed` parses `icons.svg` XML (use `encoding/xml` `xml.Name`/`Token` decoder — stdlib!) and asserts no duplicate `id`s and all new IDs match `^(cloud|k8s|iam|sev|status)-[a-z0-9-]+$`.

---

## 2. Two icon systems — keep geometry and purpose strictly separate

| System | Sprite file | Visual geometry & CSS | Size & where used | Why |
| --- | --- | --- | --- | --- |
| **A. KubeHunt monochrome stroke & shape icons** | `static/icons.svg` (existing + new prefixed symbols) | `viewBox="0 0 16 16"`, stroke `1.5px` `currentColor` round cap/join (or explicit `fill="currentColor" stroke="none"` inside `sev-*` filled symbols so `.icon` defaults never leak). Colors via `currentColor` inherited from parent element. | **16px** default (`16×16`), never smaller than 12px for simple stroke icons and **never 10px for `sev-*` symbols** (10px squares were too small — 10px cutouts illegible; minimum `sev-*` render size **16px**). Used in sidebar nav, buttons, chips, table cells, severity badges, compact graph badges. | Matches KubeHunt's theme (light/dark toggle via `color`), CSP-safe external `<use href="/static/icons.svg#...">`, tiny payload, sharp at small sizes. |
| **B. Official Kubernetes resource icons (unlabeled)** | Separate sprite file **`static/k8s-icons.svg`** (created by build/generator script — see §4) | Official heptagonal badge `#326ce5` with `#ffffff` cutout glyphs, normalized to `viewBox="0 0 24 24"` with explicit `fill`/`stroke` attributes on paths, wrapper `<svg class="icon-k8s" ...>` where CSS is `.icon-k8s { width: 24px; height: 24px; fill: initial; stroke: initial; flex: none; }` — **never put `class="icon"` on official K8s icons** because `.icon { fill:none; stroke:currentColor }` would override/erase badge fills on child paths that don't set inline `fill` (e.g., `<g>` inherited fills or detail strokes)! | **20–24px** (24px default in cards/graph node icon slots; 20px in inventory table rows — at 16px intricate cutouts like `secret`/`netpol`/`crb` become muddy). Used in inventory rows, resource detail headers, graph node large icon slots, asset catalog. | Preserves official Kubernetes resource icon recognition without recoloring trademark mark; separate CSS class avoids `fill:none` destruction. |

**For offline standalone SVG downloads:** remember `chart.go` `Standalone()` downloads a single `.svg` file. External `<use href="/static/icons.svg#...">` or `<use href="/static/k8s-icons.svg#...">` will **not resolve offline** when that file is opened on another computer!
- For charts/graphs rendered by `internal/chart` Go code, inline minimal geometry: either (a) inline `<path d="...">` strings from a Go `iconPaths` map kept in sync with `icons.svg` by a unit test (`TestIconPathsMatchSprite` parses `icons.svg` and compares `d` attributes for every key in `iconPaths`), or (b) for official K8s badge icons in exported SVGs, inline the full normalized `<path>` set from `static/k8s-icons.svg` via `//go:embed` at build time (`go:embed` of sprite SVG or pre-extracted map — build a tiny generator script `internal/chart/gen_icons.go` with `//go:build ignore` that reads `internal/web/static/k8s-icons.svg` and emits `icons_generated.go` map — deterministic generation, zero runtime external `<use>`). Generator approach is clean and avoids hand-copy drift — specify `go generate` command and CI check `git diff --exit-code` after running generator so committed `icons_generated.go` never goes stale.

---

## 3. New monochrome symbols to add to `static/icons.svg` (System A)

### 3.1 Severity shape icons (`sev-*`) — exact copy-paste symbols (verified template from research)

All inner `!` / `i` / `–` cutouts are **transparent negative space via `fill-rule="evenodd"`** so they show the card background behind them — no white-on-yellow contrast failure in dark mode! All paths set explicit `fill`/`stroke` so `.icon` CSS rules never corrupt them. Render wrapper with `style`? **No inline style allowed (strict CSP)** — set color via CSS classes:

In `app.css` (or `chart.css` for chart-internal severity icons — define in `app.css` UI tokens, plus `chart.css` light `--sev-*-mark` tokens so graph SVG exported standalone has severity icon colors! Define CSS classes for each severity icon):
```css
.sev-icon-critical { color: var(--critical); }
.sev-icon-high { color: var(--high); }
.sev-icon-medium { color: var(--medium); }
.sev-icon-low { color: var(--low); }
.sev-icon-info { color: var(--info); }
.sev-icon-unknown { color: var(--info); }
```
Wrapper usage: `<svg class="icon sev-icon-critical" aria-hidden="true" viewBox="0 0 16 16"><use href="/static/icons.svg#sev-critical"></use></svg>` — CSS `color` inherits into `<use>` shadow tree and into `<path fill="currentColor">` cleanly! (Verify in browser visual QA that `currentColor` propagates through external `<use>` — it does in SVG2 all evergreen browsers; `color` inherits into shadow DOM, which is why `icons.svg` works today with `stroke: currentColor`.)

Symbols to add verbatim:
```xml
<symbol id="sev-critical" viewBox="0 0 16 16">
  <path fill="currentColor" stroke="none" fill-rule="evenodd"
        d="M4.5 1H11.5L15 4.5V11.5L11.5 15H4.5L1 11.5V4.5Z
           M7.2 4H8.8V9.2H7.2Z
           M8.85 11.4A0.85 0.85 0 1 1 7.15 11.4A0.85 0.85 0 1 1 8.85 11.4Z"/>
</symbol>
<symbol id="sev-high" viewBox="0 0 16 16">
  <path fill="currentColor" stroke="none" fill-rule="evenodd"
        d="M6.9 2.2Q8 0.8 9.1 2.2L14.6 12.5Q15.3 14 13.6 14H2.4Q0.7 14 1.4 12.5Z
           M7.25 5.8H8.75V10H7.25Z
           M8.8 11.8A0.8 0.8 0 1 1 7.2 11.8A0.8 0.8 0 1 1 8.8 11.8Z"/>
</symbol>
<symbol id="sev-medium" viewBox="0 0 16 16">
  <path fill="currentColor" stroke="none" fill-rule="evenodd"
        d="M7 1.4Q8 0.4 9 1.4L14.6 7Q15.6 8 14.6 9L9 14.6Q8 15.6 7 14.6L1.4 9Q0.4 8 1.4 7Z
           M5.5 7.2H10.5V8.8H5.5Z"/>
</symbol>
<symbol id="sev-low" viewBox="0 0 16 16">
  <path fill="currentColor" stroke="none" d="M8 1.5A6.5 6.5 0 1 1 7.99 1.5Z"/>
</symbol>
<symbol id="sev-info" viewBox="0 0 16 16">
  <path fill="currentColor" stroke="none" fill-rule="evenodd"
        d="M3 2H13Q14 2 14 3V13Q14 14 13 14H3Q2 14 2 13V3Q2 2 3 2Z
           M7.25 6.6H8.75V11.8H7.25Z
           M8.85 4.5A0.85 0.85 0 1 1 7.15 4.5A0.85 0.85 0 1 1 8.85 4.5Z"/>
</symbol>
```
Severity -> icon ID map (Go helper `severityIcon(sev domain.Severity) string` — single helper used everywhere so never mapped ad-hoc in templates):
`critical` -> `sev-critical`, `high` -> `sev-high`, `medium` -> `sev-medium`, `low` -> `sev-low`, `info` -> `sev-info`, `unknown`/default -> `status-unassessed`.

### 3.2 Coverage / assessment state icons (`status-*`) — separate family from severity

**Never reuse severity shapes for pass/fail states** (Critical ≠ Failed: a Low control can fail, a Critical control can pass!). Two orthogonal badges side-by-side in tables: result state badge (`Failed`) + severity impact icon+label (`Critical`).

IDs to add (standard `.icon` stroke style — paths below follow 16×16 1.5px stroke geometry; `status-unassessed` sets explicit inner fill/stroke attributes like `sev-*` for clarity or plain stroke paths with class `icon`):
- `status-passed` — circle with check: `<circle cx="8" cy="8" r="6"/><path d="M5.3 8.2l1.8 1.8 3.7-4"/>` (color class `.st-passed { color: var(--ok); }`).
- `status-failed` — circle with `×` (**circle, not octagon**, so never confused with `sev-critical` octagon): `<circle cx="8" cy="8" r="6"/><path d="M5.7 5.7l4.6 4.6M10.3 5.7l-4.6 4.6"/>` (color class `.st-failed { color: var(--critical); }`).
- `status-partial` — half-filled circle via explicit SVG geometry (not CSS gradient so forced-colors renders solid half fill cleanly): `<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor"/><path fill="currentColor" stroke="none" d="M8 2a6 6 0 0 0 0 12Z"/>` (explicit attributes — works inside `.icon` wrapper).
- `status-unassessed` — dashed ring with `?` (shared glyph for `not_assessed` coverage AND `unknown` severity so one glyph = one meaning `"KubeHunt does not know"` — `aria-label`/visible text `"Not assessed"` or `"Unknown"` matches context):
  `<circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.5" stroke-dasharray="2.6 1.8"/><path fill="currentColor" stroke="none" d="M6.3 5.7Q6.4 4 8.1 4Q9.8 4 9.8 5.6Q9.8 6.7 8.7 7.2Q8 7.5 8 8.3V8.8H7.1V8.1Q7.1 7 8.1 6.6Q8.8 6.3 8.8 5.6Q8.8 4.9 8.1 4.9Q7.3 4.9 7.2 5.7Z M7.1 10.2H8.2V11.3H7.1Z"/>` (color class `.st-unassessed { color: var(--info); }` — text label `Not assessed` in `var(--text)` beside it).
- `status-manual` — clipboard/person review: `<rect x="3.5" y="2.5" width="9" height="11" rx="1.5"/><path d="M6 2.5h4v2H6zM5.8 8h4.4M5.8 11h3"/>` (color `var(--medium)` via `.st-manual`, text `"Needs review"` or `"Manual"`).
- `status-na` — circle with minus (not applicable, excluded from denominator): `<circle cx="8" cy="8" r="6"/><path d="M5.2 8h5.6"/>` (color `var(--info)` / muted, text `"Not applicable"`).
- `status-restricted` — lock icon for `Restricted` scope without permission (§11): `<rect x="3.5" y="7" width="9" height="6.5" rx="1.2"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/>` (reuse existing `keys` or `info` icon if lock already exists — `keys` exists but is a key not lock; `status-restricted` explicit is fine).

### 3.3 Cloud, IAM, and network icons (stroke style, original geometry)

Create original simple stroke glyphs (not traced brand logos — brand logos handled in §5–6):
| Icon ID | Meaning | Geometry guidance (16×16, stroke 1.5 round) |
| --- | --- | --- |
| `cloud-environments` | Nav icon for `/clouds` (multi-cloud fleet) | Cloud outline with two small connected nodes beneath: `<path d="M4 9.5a3 3 0 0 1 .6-5.9A4 4 0 0 1 12 4.6a2.5 2.5 0 0 1-.3 4.9H4Z"/><path d="M6 12.5h4M8 9.5v3M4.5 12.5v1.5M11.5 12.5v1.5"/>` (refine visually at 16px) |
| `cloud-account` | Cloud account / subscription / project | Cloud outline with small key/user dot inside |
| `cloud-lb` | Cloud load balancer (ELB/ALB/NLB, GCE LB, Azure LB) | Entry port splitting to three target lines (`<path d="M2 8h4M6 8l6-4M6 8h6M6 8l6 4"/>` + small circles at endpoints `r=1.5` at `(3,8)` and `(12.5,4)/(13,8)/(12.5,12)` — refined clean hub-spoke glyph) |
| `cloud-sg` / `iam-firewall` | Security group / firewall rule | Shield with horizontal rule lines (`M8 1.8l5 2v4c0 3.2-2.3 5.4-5 6.4-2.7-1-5-3.2-5-6.4v-4z` + `M5.5 6h5M5.5 9h3` — shield silhouette differs from `coverage` shield-check by having lines not check!) |
| `cloud-vpc` | VPC / VNet network boundary | Dashed rounded rectangle with 3 inner small squares/nodes (network boundary containment glyph — use `<rect x="1.5" y="2.5" width="13" height="11" rx="2" stroke-dasharray="2.5 2"/>` + 3 small rects inside) |
| `cloud-kms` | KMS key / Key Vault / KMS encryption | Key glyph inside shield or key ring (`<circle cx="5.5" cy="8" r="2.5"/><path d="M8 8h6M12 8v2.5M13.5 8v1.8"/>`) |
| `cloud-bucket` | Object storage (S3 / GCS / Blob) | Cylinder/bucket outline (`<ellipse cx="8" cy="3.5" rx="5" ry="1.8"/><path d="M3 3.5v9c0 1 2.2 1.8 5 1.8s5-.8 5-1.8v-9M3 8c0 1 2.2 1.8 5 1.8s5-.8 5-1.8"/>`) |
| `cloud-db` | Database / managed data store | Cylinder (`<ellipse cx="8" cy="3.5" rx="5" ry="2"/><path d="M3 3.5v9c0 1.1 2.2 2 5 2s5-.9 5-2v-9M3 8c0 1.1 2.2 2 5 2s5-.9 5-2"/>`) |
| `iam-role` | IAM Role / Managed Identity | Person/hex badge with trust arrow (`<circle cx="6.5" cy="5.5" r="2.5"/><path d="M2.5 13c0-2.2 1.8-3.5 4-3.5s4 1.3 4 3.5M11 8.5h3.5M13 7l1.5 1.5L13 10"/>`) |
| `iam-trust` | Trust policy / OIDC federation | Two interlocking chain links (`<rect x="2" y="5.5" width="7" height="5" rx="2.5"/><rect x="7" y="5.5" width="7" height="5" rx="2.5"/>` — offset slightly or overlapping rects with link bridge path) |
| `iam-policy` | IAM policy / access entry | Document with `✓`/check shield (`<path d="M4 1.8h5.5L12.5 5v8.5H4z"/><path d="M9 2v3h3M6 9l1.3 1.3L10 7.5"/>`) |
| `k8s-pod` | Custom mono Pod fallback (for 16px badges where official 24px K8s icon too detailed) | Hexagon outline with inner cube/square (`<path d="M8 1.6l5.6 3.2v6.4L8 14.4l-5.6-3.2V4.8z"/><rect x="5.5" y="5.5" width="5" height="5" rx="0.8"/>`) |
| `k8s-rbac` | RBAC rule / ClusterRole | Key + shield (`<path d="M8 1.8l5 2v4c0 3-2 5-5 6-3-1-5-3-5-6v-4z"/><path d="M6 8h4M8 6v4"/>`) |
| `k8s-gateway` | Gateway API Gateway / HTTPRoute (Phase 2) | Gate arch (`<path d="M2 14V5l6-3 6 3v9M5 14V7.5M11 14V7.5M2 14h12M5 10.5h6"/>`) |
| `service-discovery` / `k8s-endpointslice` | EndpointSlice / modern K8s kind missing from official icon set | Endpoints node trio (`<circle cx="4" cy="5" r="1.6"/><circle cx="12" cy="5" r="1.6"/><circle cx="8" cy="12" r="1.6"/><path d="M5.5 5h5M4.8 6.5l2.2 4M11.2 6.5l-2.2 4"/>`) |
| `globe` | Internet / external exposure (16px crisp — replaces text-only where icon compact) | Circle with meridians (`<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c1.8 1.7 2.6 3.6 2.6 6S9.8 12.3 8 14c-1.8-1.7-2.6-3.6-2.6-6S6.2 3.7 8 2Z"/>`) |
| `brand-chip`? **No `brand-chip` icon needed** — use CSS `.provider-tag` neutral text pill for `EKS`/`GKE`/`AKS` text chips (§6.2). |

Geometry process rule: symbols above give exact or starter paths — **run visual QA screenshot page (`KUBEHUNT_FIXTURE` icon gallery route or static test template in browser fixture — add `/__fixtures/icons` ONLY inside `TestBrowserFixture` test harness (never production route!) rendering every `icons.svg` and `k8s-icons.svg` symbol at 16px, 20px, 24px on light & dark surfaces in a labeled grid, then open/screenshot and eyeball for clipped cutouts, off-center glyphs, or broken paths** (dataviz step 7 applies to icons too!). Do not add fixture-only routes to production `routes.go` (`api_test.go`/`links_test.go` and `openapi` checks shouldn't see test routes — guard fixture route registration inside `browser_test.go` via `mux` override on the fixture test server or render a standalone test template page with inline copy of SVG symbols served by a tiny test HTTP handler in `browser_test.go` — **standalone static HTML file or `httptest.Server` handler in `browser_test.go` outside main console mux** is cleanest and zero production surface!).

### 3.4 CSS rules for icons (CSP-safe, no inline styles)

```css
/* app.css */
.icon-20 { width: 20px; height: 20px; }
.icon-24 { width: 24px; height: 24px; }
.icon-k8s { width: 24px; height: 24px; flex: none; fill: initial; stroke: initial; }
.provider-tag {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 1px 6px; border: 1px solid var(--border); border-radius: 4px;
  background: var(--surface); color: var(--text);
  font-size: 11px; font-weight: 600; line-height: 16px; white-space: nowrap;
}
.provider-tag .mono { font-size: 11px; }
.st-passed { color: var(--ok); } .st-failed { color: var(--critical); }
.st-partial { color: var(--high); } .st-manual { color: var(--medium); }
.st-unassessed, .st-na { color: var(--info); }
@media (forced-colors: active) {
  .icon, .icon-k8s { forced-color-adjust: auto; }
  .st-passed, .st-failed, .st-partial, .st-manual, .st-unassessed { color: CanvasText; }
  .provider-tag { border-color: CanvasText; color: CanvasText; }
}
```
Note `.icon-k8s` `fill: initial; stroke: initial` on `<svg>` — child `<path>` elements inside official K8s symbols have explicit `fill="#326ce5"` / `fill="#ffffff"` attributes (set explicit on every `<path>` during normalization — §4 step 3 — so inheritance from `<svg class="icon-k8s">` never overrides child presentation attributes; CSS `fill` on parent only inherits when child doesn't specify `fill` presentation attribute, so explicit `fill` on child wins. Setting `fill: initial` on parent is belt-and-suspenders). For `status-partial` path with explicit `fill="currentColor" stroke="none"` attributes on child, parent `.icon` CSS `fill:none` also only inherits to children lacking explicit `fill` -> child explicit `fill` attribute beats inherited CSS? **CSS cascade vs presentation attributes specificity:** a presentation attribute on an element acts as a style rule with specificity 0 on *that element*; inherited CSS on a parent element never overrides a presentation attribute on the child because inheritance only applies when the child has no specified value of its own. Correct — child `fill="currentColor"` attribute on child `<path>` always wins over inherited `fill: none` from `.icon` on `<svg>`. Confirmed CSS cascade fundamentals — that's why `sev-*` symbols setting `fill`/`stroke` directly on `<path>` work inside `.icon`.

---

## 4. Official Kubernetes resource icons (`k8s-icons.svg`)

### 4.1 Verified upstream paths, slugs, license, and trademark (December 2026)

- Upstream repo: `https://github.com/kubernetes/community/tree/master/icons` — `icons/svg/` contains three subdirectories: `resources/`, `infrastructure_components/`, `control_plane_components/` (each with `labeled/` and `unlabeled/` variants — **unlabeled** used by KubeHunt so no text baked into icon geometry).
- **Exact 31 slugs in `icons/svg/resources/unlabeled/` (verified live via GitHub Contents API on 2026-12-28):**
  `c-role` (ClusterRole), `cm` (ConfigMap), `crb` (ClusterRoleBinding), `crd` (CustomResourceDefinition), `cronjob` (CronJob), `deploy` (Deployment), `ds` (DaemonSet), `ep` (Endpoints), `group` (Group), `hpa` (HorizontalPodAutoscaler), `ing` (Ingress), `job` (Job), `limits` (LimitRange), `netpol` (NetworkPolicy), `ns` (Namespace), `pod` (Pod), `psp` (**legacy PodSecurityPolicy — removed from Kubernetes in v1.25! Do NOT use `psp` for Pod Security Admission (PSA) badges — use `shield`/`k8s-rbac` or custom stroke icon labeled `PSA` for Pod Security Admission**), `pv` (PersistentVolume), `pvc` (PersistentVolumeClaim), `quota` (ResourceQuota), `rb` (RoleBinding), `role` (Role), `rs` (ReplicaSet), `sa` (ServiceAccount), `sc` (StorageClass), `secret` (Secret), `sts` (StatefulSet), `svc` (Service), `user` (User), `vol` (Volume), `vpa` (VerticalPodAutoscaler).
- **`icons/svg/infrastructure_components/unlabeled/` exact 4 slugs (verified live via GitHub Contents API):**
  `ca` (certificate authority), `control-plane`, `etcd` (etcd — note `etcd` is in `infrastructure_components`, verified live!), `node` (**Node is here in `infrastructure_components`, NOT in `resources/`**).
- **Control plane component slugs:** upstream README lists `api` (kube-apiserver), `c-c-m` (cloud-controller-manager), `c-m` (controller-manager), `k-proxy` (kube-proxy), `kubelet`, `sched` (scheduler) — note `GET .../contents/icons/svg/control_plane_components/unlabeled` returned **HTTP 404** during live verification on 2026-12-28 even though `icons/svg/` listed `control_plane_components` (check `icons/svg/control_plane_components` children — maybe `unlabeled` directory renamed or files directly inside `control_plane_components/`!). **Generator robustness rule:** generator script lists files from GitHub Contents API (or local shallow git archive zip of pinned commit) and matches **actual existing `*.svg` filenames** — logs a warning and falls back to KubeHunt monochrome icon (`api` -> `terminal` or custom `k8s-apiserver`, `kubelet` -> `k8s-pod`) for any missing slug rather than failing silently or 404ing build. Never hardcode unverified folder URLs in runtime code (all icons committed into repo so runtime never calls GitHub anyway!).

### 4.2 License — choose Apache-2.0 uniformly

- `icons/README.md` (verified raw fetch 2026-12-28): icons are licensed at user's choice under **Apache-2.0 OR CC-BY-4.0** ("CC-BY-4.0 (Creative Commons Attribution 4.0 International)"). There is **no `icons/LICENSE` file** (404 verified); repository root `LICENSE` contains Apache License 2.0 text; `icons/README.md` states the dual-license choice and trademark note (`Kubernetes logo is a registered trademark of The Linux Foundation` -> `https://www.linuxfoundation.org/trademark-usage/`).
- **Decision: use Apache-2.0** for Kubernetes icons. Reasons:
  - Apache-2.0 imposes no on-screen attribution placement or CC BY "indicate changes" display requirement on every screen where icons appear (cleaner for compact security tables), and integrates naturally with KubeHunt's existing third-party license packaging (`internal/attack/LICENSE.txt` precedent for MITRE matrix).
  - Still **include license & source notices** in a new top-level `THIRD_PARTY_NOTICES.md` (shipped in release archives via `scripts/build-release.sh` — update `build-release.sh` to include `THIRD_PARTY_NOTICES.md` and `LICENSE`/`THIRD_PARTY_NOTICES/` files in tarballs/zips alongside binary! Check `scripts/build-release.sh` current archive contents and add notices file) and an **About / Legal notices** UI page/section:
    - Copy full Apache License 2.0 text into `THIRD_PARTY_NOTICES/kubernetes-icons-LICENSE-2.0.txt` (or single section in `THIRD_PARTY_NOTICES.md`) + attribution block: *"Kubernetes resource icons from github.com/kubernetes/community (icons/svg/...), pinned at commit `<FULL_SHA>`, Copyright The Kubernetes Authors, licensed under Apache License, Version 2.0 (chosen from upstream dual Apache-2.0 / CC BY 4.0 grant). Normalized to viewBox 0 0 24 24; badge and glyph geometry unchanged."*
    - Record the **pinned upstream commit SHA** in the generator script header (`internal/chart/gen_k8s_icons.go` or `scripts/generate-k8s-icons.py` — Python stdlib script using `urllib.request` to fetch tarball zip at pinned commit from `https://codeload.github.com/kubernetes/community/tar.gz/<SHA>`, extracts only needed `icons/svg/.../unlabeled/*.svg`, parses XML with `xml.etree.ElementTree`, normalizes into `internal/web/static/k8s-icons.svg` deterministically). **Never run Python scripts from inside downloaded untrusted tarballs** (environment rule: extract to clean temp dir, run our own script from repo with `python -I` passing archive path as argument — document this exact safe invocation in generator header!). We write pure-XML transform ourselves (stdlib `xml.etree.ElementTree` only — never execute anything from tarball).

### 4.3 Normalization algorithm (geometry untouched, uniform scale only)

Upstream SVGs are Inkscape XML with `width="18.035334mm" height="17.500378mm"` and `viewBox="0 0 18.035334 17.500378"` — mm units and verbose `<sodipodi:namedview>` / `<metadata>` blocks; badge is `#326ce5` heptagon + `#ffffff` cutouts.

Generator transform:
1. Parse with `xml.etree.ElementTree`, find `<svg>` root, discard `<metadata>`, `<sodipodi:namedview>`, `<title>`? Keep `<title>` out of symbol (symbol `<title>` overrides accessible name of `<use>` icon unexpectedly — strip `<title>` and `<desc>` inside symbol so `<svg aria-hidden="true">` or explicit visible text label controls name!). Remove all `id` attributes on inner `<path>`s (upstream paths have Inkscape `id="path1234"` — **duplicate IDs inside `<symbol>` instances referenced via `<use>` are mostly isolated, but inline copies into standalone SVG would create hundreds of duplicate DOM `id`s! Strip all inner `id`, `sodipodi:*`, `inkscape:*`, `xmlns:svg` redundant attrs in generator — critical detail to prevent duplicate DOM IDs**).
2. Wrap all original graphic child elements (`<path>`, `<g>`, `<circle>`, etc.) inside a single `<g transform="translate(1.0,1.33) scale(1.2198)">` computed to fit inside `22×22` of a `viewBox="0 0 24 24"` box with 1px optical margin centered: `scale = 22.0 / 18.035334 = 1.219839...` -> compute exact `scale` in Python `22.0 / orig_w`, offsets `tx = (24.0 - orig_w*scale)/2` and `ty = (24.0 - orig_h*scale)/2` rounded to 4 decimals (never hardcode approx offsets — compute from each source file's `viewBox` width & height so even differently-sized upstream boxes center uniformly!). Also translate original viewBox origin if min-x/min-y non-zero (`translate(tx, ty) scale(s) translate(-minX, -minY)`).
3. Explicitly set `fill` on every `<path>` lacking `fill` attribute (inherit effective fill from parent `<g fill="...">` by resolving parent group `fill` down onto leaf shapes during flatten — simplest robust approach: **flatten nested `<g>` transform inheritance?** Upstream `pod.svg`/`deploy.svg` verified simple `<g>` groups with `transform` and child `<path style="fill:#326ce5...">` or `fill` attributes — CSS `style="fill:#326ce5;..."` inline `style` attributes inside SVG would **violate KubeHunt's strict CSP `style-src`** when inlined in standalone SVG or served `<svg><use>`! **CRITICAL CSP TRAP: Inkscape SVGs encode fills as `style="fill:#326ce5;fill-opacity:1;stroke:none"` inline `style` attributes!** Must strip `style` attributes and convert CSS declarations in `style` into SVG presentation attributes (`style="fill:#326ce5;stroke:none"` -> `fill="#326ce5"` `stroke="none"` attributes) in the generator! And because external CSS `.icon-k8s` has no `fill:none` and inline presentation attributes like `fill="#326ce5"` beat CSS rules without `!important` — safe. Also remove `style` attributes containing `opacity` -> convert `fill-opacity`/`stroke-opacity` to presentation attributes (`fill-opacity` attribute is not `style` — CSP-compliant!). Assert in generator & unit test: **`k8s-icons.svg` contains zero `style=` substrings** — CSP guarantee verified by automated test!).
4. `<symbol id="k8s-<slug>" viewBox="0 0 24 24">...</symbol>` inside root `<svg xmlns="http://www.w3.org/2000/svg">` — prefix IDs with `k8s-` inside `k8s-icons.svg` (`k8s-pod`, `k8s-c-role`, `k8s-ns`...) so ID namespace consistent even though in separate file (keeps `k8s-` prefix convention everywhere, template helper passes `"k8s-"+slug` to `<use href="/static/k8s-icons.svg#{{.}}">`).
5. Pin & license metadata comment at top of generated file: XML comment `<!-- Generated from kubernetes/community@<SHA> under Apache-2.0 (icons/README.md dual license choice). Do not edit by hand. -->` (XML comments fine; test strips comment before checking `style=`).

### 4.4 Kind -> official slug lookup table (Go — never guess from Kind name)

Put in `internal/web` or `internal/chart` single function `KubernetesIconSlug(kind string) string` (tested for all kinds):
| K8s Kind / resource | Symbol ID (`k8s-` + slug) | Notes |
| --- | --- | --- |
| `Pod` | `k8s-pod` | Use for containers sub-rows too with container name label |
| `Deployment` | `k8s-deploy` | Never `"deployment"` |
| `ReplicaSet` | `k8s-rs` | |
| `StatefulSet` | `k8s-sts` | |
| `DaemonSet` | `k8s-ds` | |
| `Job` | `k8s-job` | |
| `CronJob` | `k8s-cronjob` | |
| `Service` | `k8s-svc` | |
| `Ingress` | `k8s-ing` | |
| `Endpoints` | `k8s-ep` | |
| `NetworkPolicy` | `k8s-netpol` | |
| `ServiceAccount` | `k8s-sa` | |
| `Role` | `k8s-role` | |
| `ClusterRole` | `k8s-c-role` | Never `"clusterrole"` |
| `RoleBinding` | `k8s-rb` | Always text label `"RoleBinding"` beside icon |
| `ClusterRoleBinding` | `k8s-crb` | Always text label `"ClusterRoleBinding"` beside icon (`crb` vs `rb` cutouts tiny) |
| `Namespace` | `k8s-ns` | Never `"namespace"` |
| `Node` | `k8s-node` | Lives in infrastructure dir upstream |
| `PersistentVolume` | `k8s-pv` | |
| `PersistentVolumeClaim` | `k8s-pvc` | |
| `StorageClass` | `k8s-sc` | |
| `ResourceQuota` | `k8s-quota` | Never `"resourcequota"` |
| `LimitRange` | `k8s-limits` | Never `"limitrange"` |
| `HorizontalPodAutoscaler` | `k8s-hpa` | |
| `CustomResourceDefinition` | `k8s-crd` | Unknown CR custom kinds -> fallback `k8s-crd` or `inventory` mono icon + explicit Kind text |
| `ConfigMap` | `k8s-cm` | (Not currently collected by KubeHunt — mapping table complete for future) |
| `Secret` | `k8s-secret` | Render **20–24px** min — icon only used to represent a Secret *reference* (never implies Secret value read!) with visible text `"Secret reference"` |
| `Group` / `User` (RBAC subjects) | `k8s-group` / `k8s-user` | |
| `ValidatingAdmissionPolicy`, `ValidatingAdmissionPolicyBinding`, `ValidatingWebhookConfiguration`, `EndpointSlice`, `Volume` -> custom mono icons (`rules`/`shield`/`k8s-endpointslice`/`k8s-pv`) + explicit Kind text label | Modern admission policies not in official 31 slugs — text Kind disambiguates; never misuse `psp` (removed PodSecurityPolicy). For Pod Security Admission references use `shield`/text `"Pod Security"` not `psp`. |

For cloud-specific resource `Kind`s (from `04` — `EKSCluster`, `EKSNodeGroup`, `EC2SecurityGroup`, `AWSElasticLoadBalancer`, `IAMRole`, `GKECluster`, `GKENodePool`, `AKSCluster`, `AKSAgentPool`, `GCPIAMServiceAccount`): never use official K8s icons on cloud objects — map via `cloudKindIcon(kind)` -> System A icons (`cloud-environments`, `iam-role`, `cloud-sg`, `cloud-lb`, `k8s-pod`, etc.).

---

## 5. Cloud provider official architecture icons — where allowed and where NOT allowed

**Legal boundary from verified vendor icon terms (December 2026 — read carefully):**
- **Microsoft Azure Icons click-wrap terms (explicit verbatim quote from official page):** *"Microsoft permits the use of these icons in architectural diagrams, training materials, or documentation. You can copy, distribute, and display the icons only for the permitted use unless granted explicit permission by Microsoft. Microsoft reserves all other rights."* Plus don'ts: don't crop, flip, or rotate; don't distort or change shape; **don't use Microsoft product icons to represent your product or service**; include product name close to icon. Gated download `Azure_Public_Service_Icons_V25.zip` (version updates — pin downloaded release version and record terms snapshot date in `THIRD_PARTY_NOTICES.md`).
- **AWS Architecture Icons:** permitted use stated as creating **"architecture diagrams"**, whitepapers, presentations, data sheets, posters (AWS Architecture Icons official page). Quarterly package releases.
- **Google Cloud product icons:** download page states for **"your diagrams, technical documentation, and more"** and links Product icons overview PDF. **Google updated product iconography in early 2025:** ~250 icons consolidated to ~40 icons — **4-color core product icons and 2-color category icons** — use current core/category icons (`core-products-icons.zip` / `category-icons.zip`), **not legacy multicolor icons** (`legacy-icons.zip`).

### Mandatory UI rule for KubeHunt:

| Placement | Which icons allowed | Rationale |
| --- | --- | --- |
| **Topology / architecture graph canvas** (cloud network & LB perimeter diagram, cloud architecture diagram inside `/clouds/clusters/{id}` Network or Context view representing cloud resources themselves) | Official AWS / Azure / Google Cloud service icons **unmodified**, each accompanied by adjacent product text label (`EKS`, `ALB`, `VPC`, `S3` / `GKE`, `GCE LB` / `AKS`, `Azure LB`, `NSG`) inside the SVG `<g>` (inline paths/vector shapes — never `<image href="external-url">` which CSP `img-src` may block and breaks offline!). | Matches the permitted use ("architectural diagrams, training materials, or documentation") and Microsoft's "include product name close to icon" rule. Icons depict those cloud services in an architecture topology — not KubeHunt's UI chrome. |
| **Sidebar nav, filter chips, KPI cards, buttons, table rows, tabs, finding badges** (general product UI chrome) | **Only KubeHunt System A neutral monochrome stroke icons + plain text badges** (`AWS · EKS`, `Google Cloud · GKE`, `Azure · AKS` in `.provider-tag` pill — mono `EKS`/`GKE`/`AKS` text pill is default compact badge!). If a provider brand logo is ever shown next to a cloud account header for factual identification, use **only official unmodified brand logo files under that company's brand guidelines** (smaller than KubeHunt logo, referential identification of account, no implied endorsement) after confirming compliance — **never use Azure's architecture service icons in nav/menu chips** given explicit icon terms. | Microsoft's icon license does not grant general UI decoration rights; neutral icons + text badges are clean, themeable, crisp at 16px, and zero licensing friction. |
| **Onboarding provider selection cards (Step 1 wizard)** | Onboarding step describes AWS/Google Cloud/Microsoft Azure products (can be argued documentation/onboarding illustration, but to be conservative default to **official brand logo files (not architecture service icons)** OR neutral cloud icons + provider name text `Amazon Web Services (AWS)` / `Google Cloud` / `Microsoft Azure` — prefer official brand logo wordmark/mark under brand guidelines OR plain text + neutral icon — never architecture service icons unless wizard explicitly includes architecture diagram illustration). **Conservative default: neutral `cloud-*` stroke icon + bold provider name + mono service tag `Amazon EKS` / `Google Kubernetes Engine (GKE)` / `Azure Kubernetes Service (AKS)` + one official brand logo mark at top-right if counsel confirms — default neutral is safe immediately.** | Zero ambiguity on launch without external counsel review. |

### Cloud architecture icon SVG embedding standards (for topology diagrams)
- Store selected service icons under `internal/web/static/cloud-icons/` (or embedded `//go:embed` map in `internal/chart/cloudicons/` Go files generated by script — embed SVG files via `embed.FS` in Go for inline rendering in server SVG `<svg>` groups via `<g transform="translate(x,y) scale(s)">...inner content...</g>` so CSP allows them with **zero `style=` attributes and zero `<image href>` external URLs**). Strip `id`s or prefix all inner IDs with unique prefix per icon instance (`id` prefix `<uid>-`), convert `style` -> presentation attributes (same Inkscape conversion as §4.3 — cloud architecture icons also commonly contain `style` or `fill="url(#grad1)"` gradients — gradient `<linearGradient>` defs referenced by `fill="url(#id)"` need IDs **uniquified per instance** because inline multiple `<svg>`s on one page would collide gradient `id`s and show wrong colors! Unit-test concatenated page SVG has zero duplicate `id` strings including gradient IDs — easier alternative: flatten linearGradient fills to a single representative solid `fill` hex from the official icon palette during generator normalization to eliminate `<defs>` gradient ID collisions entirely while staying visually close? **Do not alter brand icon colors per brand rules — keep gradients and prefix IDs with unique instance counter `ci-<n>-<origId>` rewriting `url(#origId)` references inside the symbol/group — string replace `url(#` -> `url(#ci-<n>-` on serialized inner group XML is exact and safe because gradient IDs inside icon group are unique to that icon instance!** Also replace `href="#` and `xlink:href="#` references similarly if `<use>` inside icon!). Document and unit-test that rewriting (`TestCloudIconInstanceIDsUnique`).
- Size in topology nodes: **24×24 or 28×28 px** icon box with label text beneath/beside in `var(--c-text)` (minimum 11px label text — Microsoft rule product name close to icon!). Never crop/rotate/flip official icons; preserve aspect ratio (`scale(sx, sy)` with `sx == sy`).

---

## 6. Brand colors, dark-theme handling, clearspace

### 6.1 Brand hex reference tokens (for logo/brand contexts ONLY — never chart series or severity colors)

| Brand | Hex values | Provenance & rules |
| --- | --- | --- |
| AWS | Amazon Orange **`#FF9900`**, White `#FFFFFF`, Squid Ink `#333E48` (and dark background surfaces often `#232F3E` / `#161D26`) | `#FF9900`, `#FFFFFF`, `#333E48` verified from Amazon Global Brand Guidelines PDF excerpt; trademark guidelines `https://aws.amazon.com/trademark-guidelines/`. Never recolor AWS logo or font; keep clearspace; never imitate AWS console trade dress (fonts/color layout). |
| Google Cloud | Standard four-color palette Blue `#4285F4`, Red `#EA4335`, Yellow `#FBBC04`, Green `#34A853` | Google Cloud official icons page links `core-products-icons.zip` and `google-cloud-product-icons.pdf`; 4-color set corroborated by references — **before any print/marketing swatch use extract exact swatch hexes from official PDF/SVG assets** rather than secondary color websites. |
| Microsoft Azure | Azure/Microsoft Blue **`#0078D4`** (and sky accent `#50E6FF` in some Azure icon gradients) | `#0078D4` verified in official Microsoft Atlas palette tokens (`https://microsoft.github.io/atlas-design/tokens/palette.html`); Azure icon gradients use official SVG gradient definitions unchanged — do not hand-approximate gradients with flat blue. |

Define CSS custom properties for any brand logo framing background tiles (e.g. `--brand-tile-bg: #ffffff`) **not** `--brand-color` fills used in charts. Explicit comment in CSS: `/* Brand reference colors only — never use for data series or severity marks (see standards 12). */`.

### 6.2 Dark theme & light theme logo presentation rules

- **Never use CSS `filter: invert()`, `filter: hue-rotate()`, or `brightness()` on provider logos or brand marks** — inversion turns AWS orange into cyan and Google blue into orange-red, destroying brand identity and violating brand guidelines (CSP also blocks inline filter styles — put class rules in CSS if ever used on non-brand images, but never on brand logos).
- **Unmodified multicolor service icons on dark cards (`#191d26`):** colored hexagon/square fills mostly read fine on dark; where dark internal details lose contrast on `#191d26`, place the **unmodified transparent SVG on a white rounded backing tile** (`<rect class="brand-tile-bg" rx="4" width="32" height="32" fill="#ffffff"/>` behind icon — backing tile behind unmodified SVG does not modify the icon itself; standard Grafana/Datadog pattern). CSS class `.brand-tile-bg { fill: #ffffff; }` (constant white in light & dark so tile always white).
- **Wordmark logos** (AWS smile wordmark, Google Cloud text lockup): on dark surfaces use **the vendor's official reversed/white-text SVG variant** from official brand package — if no official reversed variant is available, **render plain text `AWS` / `Google Cloud` / `Microsoft Azure` in `var(--text)` next to an unmodified symbol** or put unmodified wordmark on white backing pill — never create an inverted fake white version by CSS filter.
- **Clearspace & size floor:** minimum gap **8px** between a provider logo and any adjacent badge/border (measure from logo bounding box — inside rounded backing tile logo never touches tile edge: minimum 3px internal padding on white backing tile, 8px external clearspace on bare surface); minimum wordmark/logo display height **20px** (`EKS`/`GKE`/`AKS` wordmarks >=20–24px height so legible; service icons >=20px on dark). Never combine KubeHunt logo with AWS/Google/Azure/Kubernetes logos into a single lockup or put KubeHunt logo larger alongside "Powered by X" implying endorsement.

---

## 7. Kubernetes logo (`kubernetes-mark.svg`) rules

`static/kubernetes-mark.svg` already exists in repo — treat it as the official Kubernetes logo mark under Linux Foundation trademark policy (`https://www.linuxfoundation.org/trademark-usage/`, also linked in `icons/README.md`):
- **Never modify color, proportions, rotation, or overlay elements on the official logo mark** — do not apply `fill="currentColor"` or CSS filter to it. Display original blue `#326ce5` (or official LF monochrome variant if officially supplied).
- Use **nominative/adjectival word mark**: `"KubeHunt scans Kubernetes clusters"`, `"Compatible with Kubernetes on EKS, GKE, and AKS"` — never as KubeHunt's product name, domain, or compound logo. Never possessive form (`Kubernetes'` -> `"of Kubernetes"`).
- Do not use `"Powered by Kubernetes"` co-branded badge next to KubeHunt's sidebar logo (implies endorsement). Keep sidebar brand solely KubeHunt logo + `KubeHunt` text.
- If logo shown in footer/About, link it to official `https://kubernetes.io/` (LF policy permits linking official logo to project page — wrapping logo link with `aria-label="Kubernetes project website"` and `rel="noopener noreferrer"` when new tab).
- Verify ® on Linux Foundation's Trademark List at release and show first-prominent trademark notice in About/footer (text in §8 below).

---

## 8. Security semantic badges & third-party marks (MITRE, OWASP, CIS)

### 8.1 MITRE ATT&CK badges
- Keep KubeHunt's existing compliant implementation on `/attack` (`attack.html`):
  - Plain text version badge `ATT&CK v{{.Version}}` (and `MITRE ATT&CK®` text badge where ® used — KubeHunt renders trademark line `MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.` — keep exact existing attribution + license `<pre class="snippet license">` block verbatim!).
  - Technique IDs link to `https://attack.mitre.org/techniques/...` (use verified URL format from matrix IDs: base `https://attack.mitre.org/techniques/T1078/` and sub-technique `https://attack.mitre.org/techniques/T1552/005/` — build path by replacing `.` with `/` in technique ID: `strings.ReplaceAll(id, ".", "/")` -> `T1552.005` becomes `T1552/005` — exact MITRE URL rule!). External links carry `rel="noreferrer"` (existing) or `rel="noopener noreferrer"` — follow existing template attribute convention (`links_test.go`).
  - Navigator layer JSON download keeps `attack.navigator` format and MITRE license note.
- **Never** display MITRE red square logo in sidebar/cards; never say `"MITRE Approved"`, `"ATT&CK Certified"`, or `"MITRE Compliant"`. Keep exact disclaimer visible on `/attack` and cloud attack sections: **`A finding makes a technique easier. It does not mean that anyone used it.`**

### 8.2 OWASP badges
- Use plain **text badges only**: `OWASP K8s Top 10` or `OWASP Kubernetes Top 10:2025` (no wasp logo in UI — OWASP Branding Guidelines restrict logo artwork usage).
- **Allowed phrasing:** `Mapped to OWASP Kubernetes Top 10:2025`, `OWASP Kubernetes Top 10 mapping`, `OWASP K05 category checks` (always paired with coverage context like `N evaluated, M partial, K not assessed`). README already uses compliant `Mapped to the OWASP Kubernetes Top 10:2025` — match that phrasing.
- **Forbidden phrasing:** `OWASP Certified`, `OWASP Compliant`, `OWASP Approved`, `Passes OWASP security audit`, or claiming OWASP compliance certification of cluster/product (OWASP policy prohibits implying OWASP endorses or approves compliance). Instead say `"Checks in K05 evaluated by KubeHunt found no open findings"` + coverage line. Also for `DomainCloud` rules with no OWASP primary mapping (`PrimaryOWASP.ID == ""`): render **`Non-OWASP cloud control`** badge — never show blank OWASP badge or guess a category (`category` tag text `"Cloud control"` neutral pill).
- Include verbatim OWASP disclaimer (policy's suggested exact wording): **`OWASP does not endorse or recommend any product or service.`** Place in About/Trademarks and footnote on Coverage page / OWASP framework report.
- Link `OWASP Kubernetes Top 10` text on Coverage page to official `https://kubernetes-top10.owasp.org/` (verified current canonical redirect target) or existing README link `https://owasp.org/www-project-kubernetes-top-ten/` — both official. Also link a `"How KubeHunt checks work"` internal link to `/rules` (rule catalog — supports OWASP policy expectation of disclosed reproducible methodology!). Use `®` on first prominent textual use of `OWASP®` where space allows.

### 8.3 CIS Benchmark badges & licensing (STRICTEST — do not improvise)

Verified from `https://www.cisecurity.org/cis-logos-and-trademark-use-policy` (`[DOC]`):

1. **CIS logos:** **never display CIS logos in KubeHunt UI, PDF reports, or README** (logo use requires express written CIS authorization — SecureSuite membership/authorized partner agreements don't give general product UI logo rights to non-members).
2. **`"CIS Benchmarks Certified"` badge:** **forbidden** unless KubeHunt holds active Product Vendor Membership in good standing **and** express written notice from CIS of certification validation — even then badge refers only to certified product status, not cluster security. On clusters, **never** write `"CIS Certified cluster"` or `"100% CIS certified"` — write `"Checks mapped by KubeHunt to CIS Benchmark for Amazon EKS (version X.Y) show N of M assessed controls passing"` + Coverage %.
3. **Textual word mark forms:**
   - Write `CIS Benchmark for Amazon EKS` or `CIS Amazon EKS Benchmark (v2.1.0)` — include provider/service context so `CIS` isn't used ambiguously. Put symbol (`®` or `™`) on **first and prominent appearances** (page `<h1>`/section heading and report title) per current CIS **Trademark List** verified at release (`CIS Benchmarks` symbol per current list — verify whether listed as ® or ™ and use **one consistent symbol** everywhere, never ambiguous parenthetical `(or CIS Benchmarks® where listed)` in production!). Default check before ship: verify on CIS Trademark List page and put chosen exact string in a constant in `internal/compliance` templates so single source of truth.
   - Never coin combined marks like `"CIS-KubeHunt Benchmark"` or put CIS logo next to AWS/Kubernetes logo.
4. **Exact verbatim non-affiliation disclaimer (from CIS policy) — REQUIRED on every CIS framework page and exported CIS report (PDF/CSV/HTML evidence report):**
   - Policy template: **`(Title) is an independent publication and has not been authorized, sponsored or otherwise approved by CIS.`**
   - KubeHunt exact strings (define once as Go constants in `internal/compliance` or web render helper so pages & reports share identical string):
     - `CISDisclaimerTitle = "KubeHunt CIS Benchmark mapping report is an independent publication and has not been authorized, sponsored or otherwise approved by CIS."` (substitutes `(Title)` cleanly with product report title — grammatically matches template).
   - Placement: visible near framework title/limits banner on `compliance.html` when selected framework `ID` starts with `"cis"` (plus `cis-eks`, `cis-gke`, `cis-aks`), and at footer/header of CSV/HTML/PDF exports — **not buried only in About**. Retain KubeHunt's existing official-audit disclaimer on `compliance.html` verbatim as well: **`This result does not replace a certificate or an official audit.`**
5. **Trademark credit block (About/Legal page + `THIRD_PARTY_NOTICES.md` + exported report credits page):**
   - After verifying symbol from current CIS Trademark List, use clean single-symbol form (example shown assuming `CIS Benchmarks®` — implementer substitutes exact symbol per Trademark List once at build and unit-tests string has no `or CIS` parenthetical):
     **`Center for Internet Security® and CIS Benchmarks® are registered trademarks of the Center for Internet Security, Inc. KubeHunt's mappings to benchmark controls are independent and have not been authorized, sponsored or otherwise approved by CIS.`** (If `CIS` alone is separate listed mark include `CIS®` per list: `Center for Internet Security®, CIS® and CIS Benchmarks® are registered trademarks of the Center for Internet Security, Inc.`).
   - Do **not** write `"KubeHunt supports the development of CIS Benchmarks"` (implies membership/support contribution we aren't claiming) — use neutral factual: `"KubeHunt maps deterministic security checks to CIS Benchmark controls."`
6. **CIS content licensing (CC BY-NC-ND / SecureSuite commercial licensing — PM & legal gate):**
   - CIS trademark policy ties noncommercial informational IP use to **CC BY-NC-ND 4.0** (NonCommercial, NoDerivatives) and benchmark downloads carry CIS terms of use (SecureSuite commercial licensing for commercial redistribution).
   - **Mandatory product/legal rule (already in `04` and `09`, reiterated here):** KubeHunt repositories and bundled JSON **must not reproduce CIS verbatim control descriptions, audit commands/prose, or remediation paragraphs** from CIS PDFs. Use **only factual section/control numbers** and **KubeHunt's own original paraphrased short titles** (matching existing `cis.json` style: `"Anonymous requests to the API server are off"`), original KubeHunt remediation guidance, and links to `https://www.cisecurity.org/benchmark/...`. Link from framework `URL` field to official CIS page. Add PM release-gate item requiring maintainer/legal review of CIS licensing/SecureSuite terms before advertising commercial CIS-certified/compliance-ready mappings (`PM` risk register R-LIC).

---

## 9. Required About / Trademarks block and static `THIRD_PARTY_NOTICES.md`

Surface in UI at a reachable route (e.g., link in sidebar footer `sidebar-note` or under `/settings` tab **`About & legal notices`** at `/settings/about` — check `/settings` subroutes in `routes.go` so path doesn't collide — `GET /settings/about` with `auth.View` or `auth.SignedIn` — legal notices should be readable by every signed-in user: `auth.SignedIn` (works even when `--auth` not enabled? `SignedIn` with local auth disabled must allow local admin/viewer per `auth.go` handling — follow how `/account/password` or public pages handle signed-in checks — use `auth.View` permission to match other informational pages so viewers always access it)). Also link to `/settings/about` from footer of exported reports.

Exact Trademarks text block (verify ®/™ on CIS & LF lists once at release before finalizing strings in constant file `internal/web/legal.go`):

> **Trademarks and third-party notices**
> - Kubernetes is a registered trademark of The Linux Foundation. Kubernetes resource icons are from `kubernetes/community`, used under the Apache License 2.0 (chosen from upstream's dual Apache-2.0 / CC BY 4.0 license grant). KubeHunt is an independent project and is not endorsed by or affiliated with The Linux Foundation. Other trademarks are the property of their respective owners.
> - Amazon Web Services, AWS, Amazon Elastic Kubernetes Service (Amazon EKS) and related AWS logos and names are trademarks or registered trademarks of Amazon.com, Inc. or its affiliates. References to AWS services identify scanned environments only and do not imply AWS sponsorship or endorsement.
> - Google Cloud, Google Kubernetes Engine (GKE) and related product names and logos are trademarks or registered trademarks of Google LLC. References and any technical illustrations identify Google Cloud services only and do not imply Google endorsement.
> - Microsoft, Azure, Azure Kubernetes Service (AKS) and related Microsoft product names are trademarks of the Microsoft group of companies. Any Microsoft icons are used only as permitted for diagrams/documentation under Microsoft's icon terms and imply no Microsoft endorsement.
> - MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. (Retain KubeHunt's full MITRE attribution and license text on `/attack` and in `THIRD_PARTY_NOTICES.md`.)
> - OWASP® is a registered trademark of the OWASP Foundation (check OWASP Branding policy symbol — policy uses `OWASP` mark with ® per 2026 policy note; verify symbol and use consistent). `OWASP does not endorse or recommend any product or service.` OWASP name references identify the OWASP Kubernetes Top 10 mapping only.
> - Center for Internet Security® and CIS Benchmarks® [or exact symbol from current CIS Trademark List] are registered trademarks of the Center for Internet Security, Inc. KubeHunt's benchmark mappings are independent publications and have not been authorized, sponsored or otherwise approved by CIS.
> - **Software licenses:** SQLite (`modernc.org/sqlite`), client-go/Kubernetes (`Apache-2.0`), CEL (`cel-go`), OpenCV? (do NOT list libraries not in go.mod — generate Go module dependency license summary via `go list -m all` at release time or include direct dependency license attributions file generated in CI release workflow — specify `go-licenses` or `go list -m -json all` + license extraction script in release CI producing `DEPENDENCY_LICENSES.txt` included in release archives — standard supply chain transparency alongside KubeHunt's existing SBOM generation!). Kubernetes icons notices + Kubernetes logo trademark note included here.

---

## 10. Icon & branding verification tests (CI blockers)

1. `TestIconSpriteWellFormedAndNoStyleAttributes` — XML parse both `icons.svg` and `k8s-icons.svg` (and embedded cloud icon SVGs): well-formed XML, zero duplicate symbol `id`s, zero `style=` strings anywhere in SVG source, zero `<script>` elements, zero `http://` or `https://` external resource references (`href` on `<use>` inside symbols must be `#local` only or absent — `icons.svg` symbols shouldn't reference external URLs). K8s `k8s-icons.svg` symbols have `viewBox="0 0 24 24"` and every leaf shape has explicit `fill` attribute.
2. `TestIconPathsMatchSprite` — Go `iconPaths` map used by chart renderers matches `icons.svg` `d` attributes for every shared ID (prevents chart icons and nav icons drifting to different drawings).
3. `TestKindToIconSlugMappings` — all `domain.InventoryKinds` (19 kinds) map to non-empty valid symbol IDs that exist in sprite symbol ID sets; `psp` not mapped to any modern PSA kind (`PodSecurityPolicy` legacy only with explicit test comment); `Node` maps to `k8s-node`; `Namespace` to `k8s-ns`; `ClusterRole` to `k8s-c-role`.
4. `TestAllBrandLogosUnmodified` — verify `kubernetes-mark.svg` hash unchanged from `origin/main` baseline (git blob hash check or file SHA-256 constant check — prevents accidental recoloring of Kubernetes mark!); brand logo SVGs in `static/brand/` have `style=` stripped and preserve official fill colors (check no `currentColor` in brand logo files — official brand logos must never use `currentColor` that would recolor them to theme text!).
5. `TestDisclaimersPresentOnCompliancePagesAndExports` — render `compliance.html` for a framework with `ID` starting `cis` and verify HTML contains exact CIS non-affiliation disclaimer string and existing `"This result does not replace a certificate or an official audit."` string; render non-CIS framework (`owasp-k8s-2025` / `nsa-cisa`) and verify CIS disclaimer **not** shown on non-CIS reports (only relevant disclaimers per framework type!); render OWASP framework and verify OWASP disclaimer appears on report/page footnote.
6. `TestTrademarkStringsHaveNoUnresolvedAlternatives` — scan `legal.go` and report templates for placeholder parentheses like `(or CIS` or `<TRADEMARK` — CI fails if developer left template placeholders unedited.
7. Visual icon gallery test (`browser_test.go` standalone `httptest` server or fixture page outside production mux): render grid of every new symbol at 16/20/24px on light `#fff` and dark `#191d26` surfaces, screenshot via Chromium if configured or manual inspection documented in PR — eyeball check for cutout alignment and truncation (dataviz step 7).
