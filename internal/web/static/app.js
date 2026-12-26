// Page behavior. Lists and filters are links and forms, so they work without
// this file. It adds the side panel, live status, shortcuts, and downloads.
(() => {
  "use strict";
  const byID = (id) => document.getElementById(id);
  const announce = (text) => { const status = byID("interaction-status"); status.hidden = false; status.textContent = text; };

  // Live state: a running job reloads the page when it ends. New results of a
  // scheduled scan are only offered, so the page never changes under a reader.
  const busy = document.body.dataset.busy === "true";
  let failed = false, offered = false, wait = busy ? 1600 : 20000;
  const poll = async () => {
    if (document.hidden && !busy) { setTimeout(poll, wait); return; }
    try {
      const response = await fetch("/status.json", {cache: "no-store", headers: {"X-Kubehunt-Background": "1"}, signal: AbortSignal.timeout(10000)});
      if (response.status === 401) { location.reload(); return; }
      if (!response.ok) throw new Error("Unavailable");
      const clusters = await response.json();
      const working = clusters.some((cluster) => cluster.scanning || cluster.busy);
      if (busy && !working) { location.reload(); return; }
      const now = clusters.reduce((sum, cluster) => sum + cluster.revision, 0);
      if (poll.last === undefined) poll.last = now;
      if (!busy && now !== poll.last && !offered) {
        offered = true;
        announce("A new scan is complete. ");
        const link = document.createElement("a");
        link.href = location.href; link.textContent = "Show the new results";
        byID("interaction-status").append(link);
      } else if (failed) byID("interaction-status").hidden = true;
      failed = false;
    } catch { failed = true; announce("The connection was interrupted. This page keeps trying."); }
    setTimeout(poll, busy ? 2500 : wait);
  };
  if (document.body.dataset.busy !== undefined && !byID("tv")) setTimeout(poll, wait);

  // Side panel: the server renders it, and this swaps it in without a reload.
  let returnTo = null;
  const showPanel = async (url, push) => {
    try {
      const response = await fetch(url, {cache: "no-store", headers: {"X-Kubehunt-Part": "detail"}, signal: AbortSignal.timeout(10000)});
      if (!response.ok) throw new Error("Unavailable");
      const part = new DOMParser().parseFromString(await response.text(), "text/html");
      byID("detail").replaceChildren(...part.body.childNodes);
      if (push) history.pushState({}, "", url);
    } catch { location.assign(url); return; }
    const open = new URL(url, location.href).searchParams.get("open");
    for (const link of document.querySelectorAll("[data-panel]")) link.closest("tr").classList.toggle("selected", new URL(link.href).searchParams.get("open") === open);
    const panel = byID("detail").querySelector(".detail-panel");
    if (panel) panel.focus();
    else if (returnTo) [...document.querySelectorAll("[data-panel]")].find((link) => new URL(link.href).searchParams.get("open") === returnTo)?.focus();
  };
  const openKey = () => new URL(location.href).searchParams.get("open");
  if (byID("detail")) {
    returnTo = openKey();
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      let link = event.target.closest("[data-panel], #close-detail");
      if (!link && !event.target.closest("a, button, input") && !String(getSelection())) link = event.target.closest(".list tbody tr")?.querySelector("[data-panel]");
      if (!link) return;
      event.preventDefault();
      if (link.id !== "close-detail") returnTo = new URL(link.href).searchParams.get("open");
      showPanel(link.href, true);
    });
    addEventListener("popstate", () => showPanel(location.href, false));
  }

  document.addEventListener("keydown", (event) => {
    if (document.querySelector("dialog[open]")) return;
    const typing = event.target.matches("input, select, textarea");
    if (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) {
      const search = byID("page-search") || byID("path-search");
      if (search) { event.preventDefault(); search.focus(); search.select(); }
    }
    if (event.key === "Escape" && !typing) byID("close-detail")?.click();
  });

  const facets = document.querySelector(".facets");
  if (facets && matchMedia("(max-width: 900px)").matches) facets.open = false;

  const search = byID("path-search");
  if (search) {
    const source = byID("path-source"), verification = byID("path-verification");
    const paths = [...document.querySelectorAll("article[data-source]")];
    const filter = () => {
      let shown = 0;
      for (const path of paths) {
        const badge = path.querySelector(".verification-result .verification-banner, .verification-result .verification-badge");
        const state = ["verified", "partial", "unverified", "pending"].find((name) => badge?.classList.contains(`verification-${name}`)) || "pending";
        path.hidden = !(path.textContent.toLowerCase().includes(search.value.trim().toLowerCase()) && (!source.value || path.dataset.source === source.value) && (!verification.value || state === verification.value));
        if (!path.hidden) shown++;
      }
      byID("path-summary").textContent = paths.length ? `${shown} of ${paths.length} paths shown` : "";
    };
    search.addEventListener("input", filter);
    source.addEventListener("change", filter);
    verification.addEventListener("change", filter);
    filter();
  }

  document.querySelectorAll('form[method="post"]').forEach((form) => form.addEventListener("submit", () => {
    document.querySelectorAll('button[type="submit"]').forEach((button) => { button.disabled = true; });
  }));

  const terminal = byID("terminal-output"), copy = byID("copy-terminal");
  copy?.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(terminal.textContent); copy.textContent = "Copied"; }
    catch { announce("The browser did not allow copying. Download the output instead."); return; }
    setTimeout(() => { copy.textContent = "Copy"; }, 1400);
  });
  byID("download-terminal")?.addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([terminal.textContent], {type: "text/plain;charset=utf-8"}));
    const link = document.createElement("a");
    link.href = url; link.download = "kubehunt-terminal.txt"; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  // Copy buttons work by delegation, because the panel arrives later.
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy], [data-copy-text], [data-copy-link]");
    if (!button) return;
    const text = button.dataset.copyText ? byID(button.dataset.copyText).textContent : new URL(button.dataset.copy || location.href, location.href).href;
    try { await navigator.clipboard.writeText(text); announce("Copied."); }
    catch { announce("The browser did not allow copying."); }
  });
  document.querySelectorAll("form[data-autosubmit]").forEach((form) => {
    form.querySelector('button[type="submit"]').hidden = true;
    form.addEventListener("change", () => form.requestSubmit());
  });

  // TV mode refreshes the page and moves to the next dashboard.
  const tv = byID("tv");
  if (tv) {
    document.documentElement.classList.add("tv");
    setTimeout(() => location.assign(tv.dataset.next || location.href), Number(tv.dataset.every) * 1000);
    document.addEventListener("keydown", (event) => { if (event.key === "Escape") location.assign(tv.dataset.exit); });
  }
})();
