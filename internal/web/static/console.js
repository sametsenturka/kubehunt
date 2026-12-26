// Navigation, theme, and command search. Every page loads this file.
(() => {
  "use strict";
  const root = document.documentElement;
  const byID = (id) => document.getElementById(id);
  const sidebar = byID("console-sidebar"), toggle = byID("sidebar-toggle"), backdrop = byID("sidebar-backdrop");
  const narrow = matchMedia("(max-width: 900px)");
  const store = {
    get: (key) => { try { return localStorage.getItem(key); } catch { return null; } },
    set: (key, value) => { try { if (value) localStorage.setItem(key, value); else localStorage.removeItem(key); } catch { /* Storage is optional. */ } },
  };

  let collapsed = store.get("kubehunt.sidebar.collapsed") === "true", opened = false;
  const update = () => {
    root.classList.toggle("sidebar-collapsed", !narrow.matches && collapsed);
    root.classList.toggle("sidebar-open", narrow.matches && opened);
    const expanded = narrow.matches ? opened : !collapsed;
    toggle.setAttribute("aria-expanded", String(expanded));
    toggle.setAttribute("aria-label", expanded ? "Collapse navigation" : "Expand navigation");
    backdrop.hidden = !narrow.matches || !opened;
    sidebar.inert = narrow.matches && !opened;
  };
  const close = () => { opened = false; update(); toggle.focus(); };
  toggle.addEventListener("click", () => {
    if (narrow.matches) opened = !opened;
    else { collapsed = !collapsed; store.set("kubehunt.sidebar.collapsed", collapsed ? "true" : ""); }
    update();
    if (narrow.matches && opened) sidebar.querySelector("a").focus();
  });
  backdrop.addEventListener("click", close);
  narrow.addEventListener("change", () => { opened = false; update(); });
  update();

  const themes = {"": "System theme", light: "Light theme", dark: "Dark theme"};
  const themeButton = byID("theme-toggle");
  const showTheme = () => {
    const label = themes[root.dataset.theme || ""];
    themeButton.setAttribute("aria-label", `${label}. Change theme`);
    themeButton.title = label;
  };
  themeButton.hidden = false;
  themeButton.addEventListener("click", () => {
    const order = Object.keys(themes);
    const next = order[(order.indexOf(root.dataset.theme || "") + 1) % order.length];
    if (next) root.dataset.theme = next; else delete root.dataset.theme;
    store.set("kubehunt.theme", next);
    showTheme();
  });
  showTheme();

  const dialog = byID("commands"), input = byID("command-input"), list = byID("command-list"), opener = byID("open-commands");
  const targets = [...sidebar.querySelectorAll("nav a")].map((link) => ({label: link.querySelector(".nav-label").textContent, note: "Page", url: link.getAttribute("href")}));
  let selected = 0;
  const select = (index) => {
    const items = [...list.children];
    if (!items.length) return;
    selected = (index + items.length) % items.length;
    items.forEach((item, position) => item.setAttribute("aria-selected", String(position === selected)));
    input.setAttribute("aria-activedescendant", items[selected].id);
    items[selected].scrollIntoView({block: "nearest"});
  };
  const show = () => {
    const query = input.value.trim();
    const found = targets.filter((item) => item.label.toLowerCase().includes(query.toLowerCase()));
    if (query) {
      const encoded = encodeURIComponent(query);
      found.push({label: query, note: "Search findings", url: `/findings?q=${encoded}`}, {label: query, note: "Search workloads in the network map", url: `/network?q=${encoded}`}, {label: query, note: "Search vulnerabilities", url: `/vulnerabilities?q=${encoded}`});
    }
    list.replaceChildren(...found.map((item, index) => {
      const row = document.createElement("li"), link = document.createElement("a"), note = document.createElement("span");
      row.id = `command-${index}`; row.setAttribute("role", "option");
      link.href = item.url; link.tabIndex = -1; link.textContent = item.label; note.textContent = item.note;
      link.append(note); row.append(link);
      return row;
    }));
    select(0);
  };
  const openCommands = () => { if (dialog.open) return; input.value = ""; show(); dialog.showModal(); input.focus(); };
  opener.hidden = false;
  opener.addEventListener("click", openCommands);
  input.addEventListener("input", show);
  dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); select(selected + (event.key === "ArrowDown" ? 1 : -1)); }
    if (event.key === "Enter") { event.preventDefault(); list.children[selected]?.querySelector("a").click(); }
  });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") { event.preventDefault(); openCommands(); }
    if (event.key === "Escape" && narrow.matches && opened) { event.preventDefault(); close(); }
  });
})();
