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
    for (const link of document.querySelectorAll("[data-panel]")) link.closest("tr, [data-row]").classList.toggle("selected", new URL(link.href).searchParams.get("open") === open);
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
      if (!link && !event.target.closest("a, button, input, label, .pick-cell") && !String(getSelection())) link = event.target.closest(".list tbody tr, [data-row]")?.querySelector("[data-panel]");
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

  // Single keys move through a list and open the triage fields. People can turn
  // them off, because speech input can trigger them by accident.
  const keys = {get on() { try { return localStorage.getItem("kubehunt.shortcuts") !== "off"; } catch { return true; } }};
  const choice = document.querySelector("[data-shortcuts]");
  if (choice) {
    choice.checked = keys.on;
    choice.addEventListener("change", () => { try { if (choice.checked) localStorage.removeItem("kubehunt.shortcuts"); else localStorage.setItem("kubehunt.shortcuts", "off"); } catch { /* Storage is optional. */ } });
  }
  document.addEventListener("keydown", (event) => {
    if (!byID("detail") || event.ctrlKey || event.metaKey || event.altKey || event.isComposing || !keys.on) return;
    if (event.target.matches("input:not([type=checkbox]), select, textarea, [contenteditable]") || document.querySelector("dialog[open], .menu:popover-open")) return;
    const key = event.key.toLowerCase();
    if (key === "j" || key === "k") {
      const links = [...document.querySelectorAll("[data-panel]")];
      if (!links.length) return;
      const now = links.findIndex((link) => new URL(link.href).searchParams.get("open") === openKey());
      const next = links[now < 0 ? 0 : Math.max(0, Math.min(links.length - 1, now + (key === "j" ? 1 : -1)))];
      event.preventDefault();
      next.closest("tr, [data-row]").scrollIntoView({block: "nearest"});
      if (next !== links[now]) next.click();
      return;
    }
    const target = {a: "triage-assignee", s: "triage-status", m: "triage-mute", "?": "shortcuts"}[key];
    if (!target || !byID(target)) return;
    event.preventDefault();
    if (key === "m" || key === "?") byID(target).click(); else { byID(target).scrollIntoView({block: "nearest"}); byID(target).focus(); }
  });

  // The selection of several findings.
  const pick = document.querySelector("[data-pick]");
  if (pick) {
    const boxes = [...document.querySelectorAll('input[form="pick"]')], all = document.querySelector("[data-pick-all]"), buttons = pick.querySelectorAll("button"), text = pick.querySelector("[data-picked]"), empty = text.textContent;
    const count = () => {
      const chosen = boxes.filter((box) => box.checked).length;
      buttons.forEach((button) => { button.disabled = !chosen; }); pick.classList.toggle("active", chosen > 0);
      text.textContent = chosen ? `${chosen} selected` : empty;
      all.checked = chosen === boxes.length; all.indeterminate = chosen > 0 && chosen < boxes.length;
    };
    all.hidden = false;
    all.addEventListener("change", () => { boxes.forEach((box) => { box.checked = all.checked; }); count(); });
    boxes.forEach((box) => box.addEventListener("change", count));
    addEventListener("pageshow", count);
    count();
  }

  // Rules can be dragged. The arrows do the same with the keyboard.
  const order = document.querySelector("[data-order]"), orderForm = byID("order-form");
  if (order && orderForm && order.querySelector('[action="/automation/order"]')) {
    const rows = () => [...order.children].map((row) => row.dataset.rule).join(",");
    const before = rows();
    let moving = null;
    for (const row of order.children) row.draggable = true;
    order.addEventListener("dragstart", (event) => { moving = event.target.closest("tr"); moving.classList.add("moving"); event.dataTransfer.effectAllowed = "move"; });
    order.addEventListener("dragover", (event) => {
      const over = event.target.closest("tr");
      if (!moving || !over) return;
      event.preventDefault();
      if (over === moving) return;
      const place = over.getBoundingClientRect();
      over[event.clientY < place.top + place.height / 2 ? "before" : "after"](moving);
    });
    order.addEventListener("dragend", () => {
      moving.classList.remove("moving"); moving = null;
      if (rows() !== before) { orderForm.elements.order.value = rows(); orderForm.requestSubmit(); }
    });
  }

  // Cards of the case board can be dragged. The menu of each card does the same.
  const cases = document.querySelector("[data-case-board]");
  if (cases) {
    let moving = null;
    const column = (event) => event.target.closest("[data-status]");
    const mark = (target) => cases.querySelectorAll("[data-status]").forEach((item) => item.classList.toggle("target", item === target));
    for (const card of cases.querySelectorAll(".case-card")) if (card.querySelector("form")) card.draggable = true;
    cases.addEventListener("dragstart", (event) => { moving = event.target.closest(".case-card"); moving?.classList.add("moving"); event.dataTransfer.effectAllowed = "move"; });
    cases.addEventListener("dragover", (event) => {
      if (!moving || !column(event)) return;
      event.preventDefault();
      mark(column(event));
    });
    cases.addEventListener("dragend", () => { mark(null); moving?.classList.remove("moving"); moving = null; });
    cases.addEventListener("drop", (event) => {
      const target = column(event);
      if (!moving || !target) return;
      event.preventDefault();
      moving.querySelector(`[data-to="${target.dataset.status}"]`)?.click();
    });
  }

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

  document.querySelectorAll('form[method="post"]').forEach((form) => form.addEventListener("submit", (event) => {
    // The browser reads the value of the pressed button after this event.
    setTimeout(() => event.defaultPrevented || document.querySelectorAll('button[type="submit"]').forEach((button) => { button.disabled = true; }));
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
