(() => {
  "use strict";

  const root = document.documentElement;
  if (root.dataset.scanning === "true" || root.dataset.aiAnalyzing === "true" || root.dataset.verifying === "true") {
    const poll = async () => {
      try {
        const response = await fetch(location.pathname, {cache: "no-store", signal: AbortSignal.timeout(10000)});
        if (!response.ok) throw new Error("Unavailable");
        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        if (!page.querySelector("#main")) throw new Error("Invalid response");
        if (!["scanning", "aiAnalyzing", "verifying"].some((key) => page.documentElement.dataset[key] === "true")) { location.reload(); return; }
        announce("Operation in progress. Results will appear automatically.");
      } catch { announce("Connection interrupted. Retrying automatically; you can also refresh this page."); }
      window.setTimeout(poll, 2500);
    };
    window.setTimeout(poll, 1600);
  }

  const search = document.getElementById("finding-search");
  const severity = document.getElementById("severity-filter");
  const findings = Array.from(document.querySelectorAll(".finding"));
  const summary = document.getElementById("filter-summary");
  const empty = document.getElementById("empty-filter");
  const byID = (id) => document.getElementById(id);
  const announce = (message) => { byID("interaction-status").hidden = false; byID("interaction-status").textContent = message; };
  const namespace = byID("namespace-filter"), owasp = byID("owasp-filter"), kind = byID("kind-filter"), sort = byID("finding-sort"), pageSize = byID("page-size");
  const populate = (select, values) => {
    if (select) [...new Set(values)].sort().forEach((v) => select.add(new Option(v === "__cluster__" ? "Cluster-scoped" : v, v)));
  };
  populate(namespace, findings.map((f) => f.dataset.namespace || "__cluster__"));
  populate(owasp, findings.flatMap((f) => f.dataset.owasp.split(" ").filter(Boolean)));
  populate(kind, findings.map((f) => f.dataset.kind));
  const searchable = new Map(findings.map((f) => [f, f.textContent.toLowerCase()]));
  let page = 1, matched = [];

  const applyFilters = () => {
    if (!search) return;
    const query = (search?.value || "").trim().toLocaleLowerCase();
    const selectedSeverity = severity?.value || "";
    let visible = 0;
    for (const finding of findings) {
      const matchesText = query === "" || searchable.get(finding).includes(query);
      const matchesSeverity = selectedSeverity === "" || finding.dataset.severity === selectedSeverity;
      finding.hidden = !(matchesText && matchesSeverity
        && (!namespace.value || (finding.dataset.namespace || "__cluster__") === namespace.value)
        && (!kind.value || finding.dataset.kind === kind.value)
        && (!owasp.value || finding.dataset.owasp.split(" ").includes(owasp.value)));
      if (!finding.hidden) visible++;
    }
    if (summary) summary.textContent = `Showing ${visible} of ${findings.length} findings`;
    if (empty) empty.hidden = visible !== 0;
    matched = findings.filter((f) => !f.hidden);
    const rank = {critical: 0, high: 1, medium: 2, low: 3, info: 4};
    matched.sort((a, b) => sort.value === "resource" ? a.dataset.resource.localeCompare(b.dataset.resource) : (rank[a.dataset.severity] ?? 5) - (rank[b.dataset.severity] ?? 5));
    const size = Number(pageSize.value), pages = Math.max(1, Math.ceil(matched.length / size));
    page = Math.min(page, pages);
    findings.forEach((f) => { f.hidden = true; });
    matched.slice((page - 1) * size, page * size).forEach((f) => { f.hidden = false; byID("finding-list").append(f); });
    summary.textContent = `${matched.length} of ${findings.length} findings match · ${Math.min(size, Math.max(0, matched.length - (page - 1) * size))} on this page`;
    byID("page-label").textContent = `Page ${page} of ${pages}`;
    byID("previous-page").disabled = page === 1;
    byID("next-page").disabled = page === pages;
  };

  [search, severity, namespace, owasp, kind, sort, pageSize].forEach((control) => control?.addEventListener(control === search ? "input" : "change", () => { page = 1; applyFilters(); }));
  byID("previous-page")?.addEventListener("click", () => { page--; applyFilters(); });
  byID("next-page")?.addEventListener("click", () => { page++; applyFilters(); });
  byID("reset-filters")?.addEventListener("click", () => { [search, severity, namespace, owasp, kind].forEach((c) => { c.value = ""; }); sort.value = "severity"; page = 1; applyFilters(); });
  ["expand", "collapse"].forEach((action) => byID(`${action}-findings`)?.addEventListener("click", () => findings.filter((f) => !f.hidden).forEach((f) => { f.open = action === "expand"; })));
  applyFilters();
  const paths = Array.from(document.querySelectorAll("article[data-source]"));
  const pathSearch = byID("path-search");
  const filterPaths = () => {
    if (!pathSearch) return;
    let count = 0;
    paths.forEach((path) => {
      const badge = path.querySelector(".verification-result .verification-banner, .verification-result .verification-badge");
      const state = ["verified", "partial", "unverified", "pending"].find((v) => badge?.classList.contains(`verification-${v}`)) || "pending";
      path.hidden = !(path.textContent.toLowerCase().includes(pathSearch.value.trim().toLowerCase()) && (!byID("path-source").value || path.dataset.source === byID("path-source").value) && (!byID("path-verification").value || state === byID("path-verification").value));
      if (!path.hidden) count++;
    });
    byID("path-summary").textContent = `${count} of ${paths.length} paths shown${count === 0 ? ". No matching paths. Adjust filters or generate AI hypotheses." : ""}`;
  };
  [pathSearch, byID("path-source"), byID("path-verification")].forEach((c) => c?.addEventListener(c === pathSearch ? "input" : "change", filterPaths));
  filterPaths();
  document.querySelectorAll("form").forEach((form) => form.addEventListener("submit", () => { announce("Request submitted. Please wait…"); document.querySelectorAll('button[type="submit"]').forEach((b) => { b.disabled = true; }); }));
  const download = (name, content, type) => {
    const url = URL.createObjectURL(new Blob([content], {type}));
    const link = document.createElement("a"); link.href = url; link.download = name;
    document.body.append(link); link.click(); link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    announce("Download prepared. Treat exported cluster metadata as sensitive.");
  };
  byID("download-terminal")?.addEventListener("click", () => download("kubehunt-terminal.txt", terminal.textContent, "text/plain;charset=utf-8"));
  byID("export-findings")?.addEventListener("click", () => download("kubehunt-filtered-findings.json", JSON.stringify({format: "kubehunt-ui-summary-v1", findings: matched.map((f) => ({ruleID: f.dataset.rule, severity: f.dataset.severity, resource: f.dataset.resource, namespace: f.dataset.namespace, categories: f.dataset.owasp.split(" "), title: f.querySelector(".finding-title strong").textContent, details: f.querySelector(".finding-details").textContent.trim()}))}, null, 2), "application/json"));
  document.addEventListener("keydown", (event) => {
    if (event.key === "/" && !event.target.matches("input, select, textarea, [contenteditable]") && !event.ctrlKey && !event.metaKey && !event.altKey) { const target = search || pathSearch; if (target) { event.preventDefault(); target.focus(); } }
    if (event.key === "Escape" && (event.target === search || event.target === pathSearch)) { event.target.value = ""; event.target.dispatchEvent(new Event("input")); }
  });

  const copyButton = document.getElementById("copy-terminal");
  const terminal = document.getElementById("terminal-output");
  copyButton?.addEventListener("click", async () => {
    if (!terminal || !navigator.clipboard) { announce("Clipboard unavailable. Download the terminal text instead."); return; }
    try {
      await navigator.clipboard.writeText(terminal.textContent);
      copyButton.textContent = "Copied";
      window.setTimeout(() => { copyButton.textContent = "Copy output"; }, 1400);
    } catch {
      copyButton.textContent = "Copy failed";
    }
  });
})();
