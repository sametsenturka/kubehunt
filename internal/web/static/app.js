// Page behavior. Lists and filters are links and forms, so they work without
// this file. It adds the side panel, live status, shortcuts, and downloads.
(() => {
  "use strict";
  const root = document.documentElement;
  const byID = (id) => document.getElementById(id);
  const announce = (text) => { const status = byID("interaction-status"); status.hidden = false; status.textContent = text; };
  const load = async (url) => {
    const response = await fetch(url, {cache: "no-store", signal: AbortSignal.timeout(10000)});
    if (!response.ok) throw new Error("Unavailable");
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    if (!page.querySelector("#main")) throw new Error("Invalid response");
    return page;
  };

  const activities = ["scanning", "aiAnalyzing", "verifying"];
  const busy = (element) => activities.some((key) => element.dataset[key] === "true");
  if (busy(root)) {
    let failed = false;
    const poll = async () => {
      try {
        const page = await load(location.pathname);
        if (!busy(page.documentElement)) { location.reload(); return; }
        if (failed) { failed = false; byID("interaction-status").hidden = true; }
      } catch { failed = true; announce("The connection was interrupted. This page keeps trying."); }
      setTimeout(poll, 2500);
    };
    setTimeout(poll, 1600);
  }

  // Side panel: the server renders it, and this swaps it in without a reload.
  let returnTo = null;
  const showPanel = async (url, push) => {
    try {
      const page = await load(url);
      byID("detail").replaceChildren(...page.querySelector("#detail").childNodes);
      const table = document.querySelector(".list tbody"), fresh = page.querySelector(".list tbody");
      if (table && fresh) table.replaceChildren(...fresh.childNodes);
      if (push) history.pushState({}, "", url);
    } catch { location.assign(url); return; }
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
    addEventListener("popstate", () => location.reload());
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
})();
