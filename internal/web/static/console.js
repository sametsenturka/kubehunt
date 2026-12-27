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
  const pages = [...sidebar.querySelectorAll("nav a")].map((link) => ({label: link.querySelector(".nav-label").textContent, detail: "", url: link.getAttribute("href")}));
  let selected = 0, asked = 0, timer = 0;
  const options = () => [...list.querySelectorAll('[role="option"]')];
  const select = (index) => {
    const items = options();
    if (!items.length) { input.removeAttribute("aria-activedescendant"); return; }
    selected = (index + items.length) % items.length;
    items.forEach((item, position) => item.setAttribute("aria-selected", String(position === selected)));
    input.setAttribute("aria-activedescendant", items[selected].id);
    items[selected].scrollIntoView({block: "nearest"});
  };
  const show = (groups) => {
    let count = 0;
    list.replaceChildren(...groups.filter((group) => group.hits.length).map((group) => {
      const box = document.createElement("div"), name = document.createElement("p");
      box.setAttribute("role", "group"); box.setAttribute("aria-label", group.name);
      name.textContent = group.name; name.className = "command-group"; name.setAttribute("aria-hidden", "true");
      box.append(name, ...group.hits.map((hit) => {
        const link = document.createElement("a"), detail = document.createElement("span");
        link.id = `command-${count++}`; link.setAttribute("role", "option"); link.tabIndex = -1;
        link.href = hit.url; link.textContent = hit.label; detail.textContent = hit.detail || "";
        link.append(detail);
        return link;
      }));
      return box;
    }));
    select(0);
  };
  const search = () => {
    const query = input.value.trim(), request = ++asked;
    const found = pages.filter((item) => item.label.toLowerCase().includes(query.toLowerCase()));
    const local = [{name: "Pages", hits: found}];
    if (query) local.push({name: "Search", hits: [{label: query, detail: "Search findings", url: `/findings?q=${encodeURIComponent(query)}`}]});
    show(local);
    clearTimeout(timer);
    if (query.length < 2) return;
    timer = setTimeout(async () => {
      try {
        const response = await fetch(`/search.json?q=${encodeURIComponent(query)}`, {headers: {"X-Kubehunt-Background": "1"}});
        if (response.ok && request === asked) show([local[0], ...(await response.json()).filter((group) => group.name !== "Pages"), local[1]]);
      } catch { /* The pages stay available without the server. */ }
    }, 150);
  };
  const openCommands = () => { if (dialog.open) return; input.value = ""; search(); dialog.showModal(); input.focus(); };
  opener.hidden = false;
  opener.addEventListener("click", openCommands);
  input.addEventListener("input", search);
  dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); select(selected + (event.key === "ArrowDown" ? 1 : -1)); }
    if (event.key === "Enter") { event.preventDefault(); options()[selected]?.click(); }
  });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") { event.preventDefault(); openCommands(); }
    if (event.key === "Escape" && narrow.matches && opened) { event.preventDefault(); close(); }
  });

  // A menu opens under its button, or above it if there is no room.
  document.addEventListener("toggle", (event) => {
    const menu = event.target;
    if (!(menu instanceof HTMLElement) || !menu.matches(".menu") || event.newState !== "open") return;
    const button = menu.anchor || document.querySelector(`[popovertarget="${CSS.escape(menu.id)}"]`);
    if (!button) return;
    const place = button.getBoundingClientRect(), size = menu.getBoundingClientRect(), edge = 8;
    const left = place.left + size.width > innerWidth - edge ? place.right - size.width : place.left;
    const below = place.bottom + 4, above = place.top - 4 - size.height;
    menu.style.left = `${Math.max(edge, Math.min(left, innerWidth - size.width - edge))}px`;
    menu.style.top = `${below + size.height > innerHeight - edge && above > edge ? above : Math.max(edge, Math.min(below, innerHeight - size.height - edge))}px`;
    menu.querySelector("input:not([type=hidden]), a, button, select, textarea")?.focus({preventScroll: true});
  }, true);
  document.addEventListener("scroll", (event) => {
    if (event.target instanceof Element && event.target.closest(".menu")) return;
    document.querySelectorAll(".menu:popover-open").forEach((menu) => menu.hidePopover());
  }, true);

  // Work in the background: the server renders its state, and the page loads again
  // when it is done.
  const follow = async () => {
    const part = document.querySelector("[data-live]");
    if (!part) return;
    try {
      const response = await fetch(part.dataset.live, {cache: "no-store", headers: {"X-Kubehunt-Part": "progress", "X-Kubehunt-Background": "1"}, signal: AbortSignal.timeout(10000)});
      if (!response.ok) throw new Error("Unavailable");
      const next = new DOMParser().parseFromString(await response.text(), "text/html").querySelector("[data-live]");
      if (!next || next.closest("main")) { location.reload(); return; }
      if (next.innerHTML !== part.innerHTML) part.replaceChildren(...next.childNodes);
    } catch { /* The next try says more. */ }
    setTimeout(follow, 2000);
  };
  setTimeout(follow, 1500);

  // Charts are drawn on the server for this width.
  const main = byID("main");
  new ResizeObserver(() => {
    const style = getComputedStyle(main);
    const width = Math.floor(main.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight));
    if (width > 0) document.cookie = `kubehunt-width=${width}; path=/; max-age=31536000; samesite=lax`;
  }).observe(main);

  // Times read as an age, and the exact time stays in the hint. Only recent ones
  // change, because an old date says more than "214 days ago".
  const ages = new Intl.RelativeTimeFormat("en", {numeric: "auto"});
  const age = (element) => {
    const seconds = (new Date(element.dateTime) - Date.now()) / 1000, size = Math.abs(seconds);
    if (Number.isNaN(seconds) || size > 30 * 86400) return;
    const text = size < 60 ? (seconds < 0 ? "just now" : "in a moment") : size < 3600 ? ages.format(Math.round(seconds / 60), "minute") : size < 86400 ? ages.format(Math.round(seconds / 3600), "hour") : ages.format(Math.round(seconds / 86400), "day");
    if (element.textContent !== text) element.textContent = text;
  };
  const showAges = (part) => part.querySelectorAll("time[datetime]").forEach(age);
  showAges(document);
  setInterval(() => showAges(document), 30000);
  new MutationObserver((changes) => changes.forEach((change) => change.addedNodes.forEach((node) => { if (node instanceof Element) { if (node.matches("time[datetime]")) age(node); showAges(node); } }))).observe(main, {childList: true, subtree: true});
})();
