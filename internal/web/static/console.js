(() => {
  "use strict";
  const root = document.documentElement;
  const sidebar = document.getElementById("console-sidebar");
  const toggle = document.getElementById("sidebar-toggle");
  const backdrop = document.getElementById("sidebar-backdrop");
  const mobile = matchMedia("(max-width: 800px)");
  let collapsed = false, opened = false;
  try { collapsed = localStorage.getItem("kubehunt.sidebar.collapsed") === "true"; } catch { /* Storage is optional. */ }
  function update() {
    root.classList.toggle("sidebar-collapsed", !mobile.matches && collapsed);
    root.classList.toggle("sidebar-open", mobile.matches && opened);
    const expanded = mobile.matches ? opened : !collapsed;
    toggle.setAttribute("aria-expanded", String(expanded));
    toggle.setAttribute("aria-label", expanded ? "Collapse navigation" : "Expand navigation");
    backdrop.hidden = !mobile.matches || !opened;
    sidebar.inert = mobile.matches && !opened;
  }
  toggle.addEventListener("click", () => {
    if (mobile.matches) opened = !opened;
    else { collapsed = !collapsed; try { localStorage.setItem("kubehunt.sidebar.collapsed", String(collapsed)); } catch { /* Keep working without storage. */ } }
    update();
    if (mobile.matches && opened) sidebar.querySelector("a").focus();
  });
  function close() { opened = false; update(); toggle.focus(); }
  backdrop.addEventListener("click", close);
  document.addEventListener("keydown", (event) => {
    if (!mobile.matches || !opened) return;
    if (event.key === "Escape") { event.preventDefault(); close(); }
    if (event.key === "Tab") {
      const links = [...sidebar.querySelectorAll("a")];
      const first = links[0], last = links[links.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); toggle.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); toggle.focus(); }
      else if (document.activeElement === toggle) { event.preventDefault(); (event.shiftKey ? last : first).focus(); }
    }
  });
  const markActive = () => {
    const page = location.pathname === "/workflows" ? "workflows" : location.pathname === "/attack-paths" ? "paths" : ["#findings", "#inventory", "#terminal"].includes(location.hash) ? location.hash.slice(1) : "overview";
    sidebar.querySelectorAll("[data-page]").forEach((link) => { if (link.dataset.page === page) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current"); });
  };
  sidebar.querySelectorAll("a").forEach((link) => link.addEventListener("click", () => { if (mobile.matches) { opened = false; update(); document.getElementById("main").focus({preventScroll: true}); } }));
  window.addEventListener("hashchange", markActive);
  mobile.addEventListener("change", () => { opened = false; update(); });
  markActive(); update();
  const distribution = document.getElementById("severity-distribution");
  if (distribution) {
    const cards = [...document.querySelectorAll(".summary-card:not(.total-card)")];
    const total = cards.reduce((sum, card) => sum + Number(card.querySelector("strong").textContent), 0);
    for (const card of cards) {
      const count = Number(card.querySelector("strong").textContent);
      if (!count || !total) continue;
      const name = card.querySelector(".summary-label").textContent;
      const bar = document.createElement("span");
      bar.className = `distribution-segment ${[...card.classList].find(c => c.startsWith("severity-"))}`;
      bar.style.flexGrow = String(count);
      bar.textContent = count / total >= 0.15 ? `${name} ${Math.round(count / total * 100)}%` : "";
      bar.title = `${name}: ${count} of ${total} findings`;
      bar.setAttribute("aria-label", bar.title);
      distribution.append(bar);
    }
    if (!total) distribution.textContent = "No findings in this snapshot. Assessment coverage still applies.";
  }
})();
