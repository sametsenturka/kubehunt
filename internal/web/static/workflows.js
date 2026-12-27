(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const types = ["source", "selection", "filter", "split", "model", "merge", "compare", "verify", "approval", "report"];
  let definition = {version: 1, nodes: [], edges: []}, selected = "", snapshot = null, run = null, active = false, inspected = "";
  const message = (text, error = false) => { $("workflow-message").textContent = text; $("workflow-message").classList.toggle("error", error); };
  const element = (tag, text, className) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (className) e.className = className; return e; };
  const button = (text, action) => { const b = element("button", text, "secondary-button"); b.type = "button"; b.addEventListener("click", action); return b; };
  const request = async (path, body) => {
    const response = await fetch(path, {method: body === undefined ? "GET" : "POST", cache: "no-store", headers: body === undefined ? {} : {"Content-Type": "application/json", "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content}, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(15000)});
    if (!response.ok) throw new Error((await response.text()).slice(0, 400));
    return response.json();
  };
  const perform = async (fn) => { try { await fn(); } catch (error) { message(error.message || "Operation failed", true); } };
  const changed = () => { $("workflow-consent").checked = false; render(); };
  const node = () => definition.nodes.find((n) => n.id === selected);
  function add(type, x = 40, y = 40) {
    if (active) return message("Cancel or finish the active run before editing.", true);
    if (definition.nodes.length >= 24) return message("Maximum 24 blocks.", true);
    if (type === "source" && definition.nodes.some((n) => n.type === type)) return message("Only one scan source is allowed.", true);
    let i = 1; while (definition.nodes.some((n) => n.id === `${type}_${i}`)) i++;
    const n = {id: `${type}_${i}`, type, x: Math.max(0, Math.min(1400, x)), y: Math.max(0, Math.min(1050, y))};
    if (type === "model") Object.assign(n, {baseURL: "https://api.groq.com/openai/v1", model: "", credential: `provider_${i}`, instructions: "Review the supplied findings and propose short, evidence-grounded attack-path hypotheses. State uncertainties."});
    if (type === "selection") n.selection = [];
    definition.nodes.push(n); selected = n.id; changed(); settings();
  }
  types.forEach((type) => {
    const b = button(type === "source" ? "Scan source" : type[0].toUpperCase() + type.slice(1), () => add(type, 40 + (definition.nodes.length % 4) * 240, 40 + Math.floor(definition.nodes.length / 4) * 160));
    b.draggable = true; b.addEventListener("dragstart", (e) => e.dataTransfer.setData("text/plain", type)); $("palette").append(b);
  });
  $("workflow-canvas").addEventListener("dragover", (e) => e.preventDefault());
  $("workflow-canvas").addEventListener("drop", (e) => { e.preventDefault(); const type = e.dataTransfer.getData("text/plain"); if (types.includes(type)) { const box = $("workflow-canvas").getBoundingClientRect(); add(type, e.clientX - box.left, e.clientY - box.top); } });
  function connections() {
    const svg = $("connections"); svg.replaceChildren();
    definition.edges.forEach((edge) => {
      const from = definition.nodes.find((n) => n.id === edge.from), to = definition.nodes.find((n) => n.id === edge.to); if (!from || !to) return;
      const x1 = from.x + 185, y1 = from.y + 35, x2 = to.x, y2 = to.y + 35;
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", `M ${x1} ${y1} C ${x1 + 70} ${y1}, ${x2 - 70} ${y2}, ${x2} ${y2}`); path.setAttribute("stroke", "#526c88"); path.setAttribute("stroke-width", "2"); path.setAttribute("fill", "none"); svg.append(path);
      const arrow = document.createElementNS("http://www.w3.org/2000/svg", "path"); arrow.setAttribute("d", `M ${x2 - 9} ${y2 - 5} L ${x2} ${y2} L ${x2 - 9} ${y2 + 5}`); arrow.setAttribute("stroke", "#526c88"); arrow.setAttribute("stroke-width", "2"); arrow.setAttribute("fill", "none"); svg.append(arrow);
    });
  }
  function render() {
    const from = $("edge-from").value, to = $("edge-to").value;
    $("nodes").replaceChildren(); $("edge-from").replaceChildren(); $("edge-to").replaceChildren();
    definition.nodes.forEach((n) => {
      $("edge-from").add(new Option(n.id, n.id)); $("edge-to").add(new Option(n.id, n.id));
      const card = element("div", undefined, `workflow-node ${n.type}${n.id === selected ? " selected" : ""}`); card.style.left = `${n.x}px`; card.style.top = `${n.y}px`;
      const header = button(n.id, () => { selected = n.id; render(); settings(); }); header.setAttribute("aria-label", `Configure ${n.id}`);
      header.addEventListener("pointerdown", (e) => {
        if (active || e.button !== 0) return;
        const startX = e.clientX, startY = e.clientY, x = n.x, y = n.y; header.setPointerCapture(e.pointerId);
        const move = (event) => { n.x = Math.max(0, Math.min(1400, x + event.clientX - startX)); n.y = Math.max(0, Math.min(1050, y + event.clientY - startY)); card.style.left = `${n.x}px`; card.style.top = `${n.y}px`; connections(); };
        header.addEventListener("pointermove", move); header.addEventListener("pointerup", () => { header.removeEventListener("pointermove", move); }, {once: true});
        header.addEventListener("pointercancel", () => header.removeEventListener("pointermove", move), {once: true});
      });
      card.append(header, element("small", n.type === "model" ? (n.model || "Configure model") : n.type === "selection" ? `${(n.selection || []).length} selected findings` : n.type)); $("nodes").append(card);
    });
    if (definition.nodes.some((n) => n.id === from)) $("edge-from").value = from;
    if (definition.nodes.some((n) => n.id === to)) $("edge-to").value = to;
    connections(); $("edge-list").replaceChildren();
    definition.edges.forEach((edge, i) => { const li = element("li", `${edge.from} → ${edge.to}`); const remove = button("Remove", () => { if (!active) { definition.edges.splice(i, 1); changed(); } }); remove.disabled = active; li.append(remove); $("edge-list").append(li); });
    providers();
  }
  $("connect").addEventListener("click", () => {
    if (active) return;
    const from = $("edge-from").value, to = $("edge-to").value;
    if (!from || !to || from === to || definition.edges.some((e) => e.from === from && e.to === to)) return message("Choose two different, not already connected blocks.", true);
    if (definition.edges.length >= 48) return message("Maximum 48 connections.", true);
    definition.edges.push({from, to}); changed();
  });
  const fields = ["namespace", "severity", "category", "baseURL", "model", "credential", "instructions"];
  function settings() {
    const n = node(); $("selected-label").textContent = n ? `${n.id} · ${n.type}` : "Select a block.";
    $("node-settings").hidden = !n || !["filter", "model"].includes(n.type);
    $("selection-panel").hidden = !n || n.type !== "selection"; $("delete-node").hidden = !n;
    fields.forEach((key) => { const input = $(`node-${key}`); input.value = n?.[key] || ""; input.parentElement.hidden = !n || (n.type === "filter" ? !["namespace", "severity", "category"].includes(key) : ["namespace", "severity", "category"].includes(key)); input.disabled = active; });
    selectionList();
  }
  $("node-settings").addEventListener("submit", (e) => { e.preventDefault(); const n = node(); if (!n || active) return; fields.forEach((key) => { if (!$(`node-${key}`).parentElement.hidden) n[key] = $(`node-${key}`).value.trim(); }); changed(); message("Block settings applied. Review providers and consent again before running."); });
  $("delete-node").addEventListener("click", () => { if (active) return; definition.nodes = definition.nodes.filter((n) => n.id !== selected); definition.edges = definition.edges.filter((e) => e.from !== selected && e.to !== selected); selected = ""; changed(); settings(); });
  const matchingFindings = () => (snapshot?.findings || []).filter((f) => JSON.stringify(f.value).toLowerCase().includes($("selection-search").value.trim().toLowerCase()));
  function selectionList() {
    const n = node(); $("selection-list").replaceChildren(); if (n?.type !== "selection") return;
    const selectedSet = new Set(n.selection || []), matches = matchingFindings();
    $("selection-count").textContent = `${selectedSet.size} selected · ${matches.length} matching (first 200 listed)`;
    matches.slice(0, 200).forEach((f) => { const v = f.value, label = element("label"), input = element("input"); input.type = "checkbox"; input.checked = selectedSet.has(f.index); input.disabled = active;
      input.addEventListener("change", () => { if (input.checked) selectedSet.add(f.index); else selectedSet.delete(f.index); n.selection = [...selectedSet]; changed(); selectionList(); });
      label.append(input, element("span", `#${f.index} ${v.severity} ${v.ruleId} · ${v.resource.kind}/${v.resource.namespace || "cluster"}/${v.resource.name}`)); $("selection-list").append(label);
    });
  }
  $("selection-search").addEventListener("input", selectionList);
  $("select-all-findings").addEventListener("click", () => { if (!active && node()?.type === "selection") { node().selection = (snapshot?.findings || []).map((f) => f.index); changed(); selectionList(); message(`${node().selection.length} findings selected. Model input limits still apply; add a Filter block if the run is too large.`); } });
  $("select-visible").addEventListener("click", () => { if (!active && node()?.type === "selection") { node().selection = [...new Set([...(node().selection || []), ...matchingFindings().map((f) => f.index)])]; changed(); selectionList(); } });
  $("clear-selection").addEventListener("click", () => { if (!active && node()?.type === "selection") { node().selection = []; changed(); selectionList(); } });
  function providers() {
    $("provider-review").replaceChildren(); const models = definition.nodes.filter((n) => n.type === "model"), refs = new Set(models.map((n) => n.credential).filter(Boolean));
    models.forEach((n) => $("provider-review").append(element("p", `${n.id} → ${n.baseURL || "Missing endpoint"} · model: ${n.model || "Missing model"} · key reference: ${n.credential || "Missing reference"}`)));
    if (!models.length) $("provider-review").append(element("p", "No model steps: no provider data egress."));
    [...$("credentials").children].forEach((label) => { if (!refs.has(label.dataset.ref)) label.remove(); });
    refs.forEach((ref) => { if ([...$("credentials").children].some((e) => e.dataset.ref === ref)) return; const label = element("label", `Run-only API key: ${ref}`); label.dataset.ref = ref; const input = element("input"); input.type = "password"; input.autocomplete = "off"; input.maxLength = 4096; label.append(input); $("credentials").append(label); });
  }
  function download(name, data) { const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: "application/json"})); const a = element("a"); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  $("export-workflow").addEventListener("click", () => download("kubehunt-workflow.json", definition));
  $("download-report").addEventListener("click", () => { if (run) download("kubehunt-workflow-run.json", run); });
  $("import-workflow").addEventListener("change", () => perform(async () => {
    if (active) throw new Error("Finish or cancel the run before importing.");
    const file = $("import-workflow").files[0]; if (!file || file.size > 128 * 1024) throw new Error("Workflow file must be under 128 KiB.");
    const parsed = JSON.parse(await file.text());
    if (parsed.version !== 1 || !Array.isArray(parsed.nodes) || parsed.nodes.length > 24 || !Array.isArray(parsed.edges) || parsed.edges.length > 48) throw new Error("Invalid version or graph size.");
    const allowed = new Set(["id", "type", "x", "y", ...fields, "selection"]);
    if (Object.keys(parsed).some((k) => !["version", "nodes", "edges"].includes(k))) throw new Error("Unknown definition field. Credentials cannot be imported.");
    parsed.nodes.forEach((n) => { if (Object.keys(n).some((k) => !allowed.has(k)) || !types.includes(n.type) || !/^[a-zA-Z0-9_-]{1,48}$/.test(n.id) || !Number.isInteger(n.x) || !Number.isInteger(n.y) || n.x < 0 || n.x > 1400 || n.y < 0 || n.y > 1050 || (n.selection && (!Array.isArray(n.selection) || n.selection.some((i) => !Number.isInteger(i) || i < 0))) || fields.some((k) => n[k] !== undefined && typeof n[k] !== "string")) throw new Error("Invalid block or unexpected credential field."); });
    parsed.edges.forEach((e) => { if (Object.keys(e).some((k) => !["from", "to"].includes(k)) || typeof e.from !== "string" || typeof e.to !== "string") throw new Error("Invalid connection."); });
    definition = parsed; selected = ""; $("credentials").replaceChildren(); changed(); settings(); message("Imported. Review selection indices against this scan, every endpoint, and instructions. Nothing has run.");
  }));
  const reset = () => { if (active) return; definition = {version: 1, nodes: [{id: "source_1", type: "source", x: 40, y: 60}, {id: "report_1", type: "report", x: 350, y: 60}], edges: [{from: "source_1", to: "report_1"}]}; selected = ""; $("credentials").replaceChildren(); changed(); settings(); };
  $("new-workflow").addEventListener("click", reset);
  $("example-workflow").addEventListener("click", () => {
    if (active) return; reset(); definition.nodes = [{id: "source_1", type: "source", x: 20, y: 200}, {id: "selection_1", type: "selection", x: 240, y: 200, selection: []}, {id: "model_a", type: "model", x: 460, y: 80, baseURL: "https://api.groq.com/openai/v1", model: "", credential: "provider_a", instructions: "Propose short evidence-grounded attack paths. State assumptions."}, {id: "model_b", type: "model", x: 460, y: 340, baseURL: "https://api.groq.com/openai/v1", model: "", credential: "provider_b", instructions: "Independently review these findings. Propose only plausible paths and list missing prerequisites."}, {id: "compare_1", type: "compare", x: 700, y: 200}, {id: "approval_1", type: "approval", x: 930, y: 200}, {id: "verify_1", type: "verify", x: 1160, y: 200}, {id: "report_1", type: "report", x: 1160, y: 400}]; definition.edges = [["source_1", "selection_1"], ["selection_1", "model_a"], ["selection_1", "model_b"], ["model_a", "compare_1"], ["model_b", "compare_1"], ["compare_1", "approval_1"], ["approval_1", "verify_1"], ["verify_1", "report_1"]].map(([from, to]) => ({from, to})); selected = "selection_1"; changed(); settings(); message("Choose findings, configure both models and keys, then review and consent. Empty selection sends no findings.");
  });
  async function loadSnapshot() { if (active) throw new Error("Cannot change snapshot during a run."); snapshot = await request("/workflows/snapshot"); definition.nodes.filter((n) => n.type === "selection").forEach((n) => { n.selection = []; }); $("snapshot-label").textContent = `Cluster: ${snapshot.cluster.Name} · Context: ${snapshot.cluster.Context} · Snapshot revision ${snapshot.revision} · ${snapshot.findings.length} findings`; changed(); selectionList(); message("Snapshot loaded. Finding selections were cleared to avoid referencing a different scan."); }
  $("reload-snapshot").addEventListener("click", () => perform(loadSnapshot));
  $("run-workflow").addEventListener("click", () => perform(async () => {
    if (!snapshot || active) throw new Error("Load a snapshot and finish any active run first.");
    if (!$("workflow-consent").checked) throw new Error("Review providers and explicitly consent before running.");
    const keys = {}; [...$("credentials").children].forEach((label) => { keys[label.dataset.ref] = label.querySelector("input").value; });
    $("run-workflow").disabled = true;
    try { await request("/workflows/run", {definition, revision: snapshot.revision, consent: true, keys}); active = true; $("workflow-consent").checked = false; [...$("credentials").querySelectorAll("input")].forEach((input) => { input.value = ""; }); message("Workflow started. Keys cleared from the form. Track progress below."); await poll(); }
    catch (error) { await poll(); throw error; }
    finally { Object.keys(keys).forEach((key) => delete keys[key]); $("run-workflow").disabled = active; }
  }));
  $("cancel-workflow").addEventListener("click", () => perform(async () => { await request("/workflows/cancel", {runID: run.id}); message("Cancellation requested. Already submitted provider work may still be billed."); }));
  function inspect(id) { inspected = id; $("step-output-title").textContent = `${id}: input, output and evidence`; $("step-output").textContent = JSON.stringify(run?.steps[id], null, 2); }
  function renderRun() {
    active = run?.status === "running"; $("run-workflow").disabled = active || !snapshot; $("cancel-workflow").disabled = !active; $("download-report").disabled = !run;
    if (!run) return; $("run-summary").textContent = `Run ${run.id.slice(0, 8)} · ${run.status} · cluster ${run.cluster.Name} · scan revision ${run.revision}`;
    $("step-results").replaceChildren();
    ["new-workflow", "example-workflow", "reload-snapshot", "connect", "delete-node", "select-all-findings", "select-visible", "clear-selection", "import-workflow"].forEach((id) => { $(id).disabled = active; });
    Object.entries(run.steps).forEach(([id, step]) => { const card = element("div", undefined, `step-card ${step.status}`); card.append(element("strong", id), element("span", step.status.replaceAll("_", " ")));
      if (step.tokens !== undefined) card.append(element("span", `${step.tokens} tokens (provider reported)`));
      if (step.startedAt && step.endedAt && !step.endedAt.startsWith("0001")) card.append(element("span", `${Math.max(0, Date.parse(step.endedAt) - Date.parse(step.startedAt))} ms`));
      if (step.error) card.append(element("p", step.error));
      card.append(button("Inspect step", () => inspect(id)));
      if (step.status === "waiting_approval") card.append(button("Approve this step", () => perform(async () => { await request("/workflows/approve", {runID: run.id, nodeID: id}); message(`Approved ${id}.`); await poll(); })));
      $("step-results").append(card);
    });
    $("workflow-claims").replaceChildren();
    const reports = run.definition.nodes.filter((n) => n.type === "report" && run.steps[n.id]?.output);
    if (reports.length) $("workflow-claims").append(element("h3", "Report hypotheses and configuration checks"));
    reports.forEach((report) => {
      const data = run.steps[report.id].output;
      if (!(data.claims || []).length) $("workflow-claims").append(element("p", `${report.id}: No structured path hypotheses. This is not a security pass.`));
      (data.claims || []).forEach((claim) => {
        const card = element("article", undefined, "panel"); const check = claim.check?.Status;
        const label = check === "CONFIGURATION_SUPPORTED" ? "Verified configuration" : check === "PARTIAL" ? "Partially verified" : check ? "Not verified / not assessed" : "Not checked";
        const color = check === "CONFIGURATION_SUPPORTED" ? "verified" : check === "PARTIAL" ? "partial" : check ? "unverified" : "pending";
        card.append(element("h3", claim.path.Title), element("p", `${report.id} · Producer: ${claim.producer} · AI hypothesis`), element("span", label, `verification-badge verification-${color}`), element("p", claim.path.Summary));
        const list = element("ol"); (claim.path.Steps || []).forEach((step) => list.append(element("li", `${step.From} → ${step.Relationship} → ${step.To}`))); card.append(list);
        card.append(element("p", "Configuration checks do not validate the narrative, assumptions, reachability or exploitability.", "verification-note"));
        const details = element("details"); details.append(element("summary", "Evidence, assumptions and check details"), element("pre", JSON.stringify({evidence: claim.path.Evidence, assumptions: claim.path.Assumptions, check: claim.check, checkedAt: claim.checkedAt}, null, 2))); card.append(details); $("workflow-claims").append(card);
      });
    });
    if (inspected) inspect(inspected); settings();
  }
  let pollTimer;
  async function poll() { clearTimeout(pollTimer); try { const fresh = await request("/workflows/status"); if (fresh?.status === "running" && (!run || run.id !== fresh.id)) { definition = JSON.parse(JSON.stringify(fresh.definition)); selected = ""; render(); } run = fresh; renderRun(); } catch { message("Run status connection interrupted. Retrying…", true); } if (active) pollTimer = setTimeout(poll, 1200); }
  reset(); perform(async () => { try { await loadSnapshot(); } finally { await poll(); } });
})();
