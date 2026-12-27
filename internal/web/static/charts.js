// Charts arrive as finished SVG with a data table. This file adds reading by
// mouse, touch, and keyboard, zoom, hidden series, and refreshes. All values come
// from the table, so the chart, the tooltip, and the table never disagree.
(() => {
  "use strict";
  const tooltip = document.createElement("div");
  tooltip.className = "chart-tooltip"; tooltip.hidden = true; tooltip.setAttribute("role", "status");
  document.body.append(tooltip);

  const widgetOf = (element) => element.closest("[data-widget], .list-chart");
  const numbers = (text) => text.split(" ").map(Number);
  const line = (text, color, strong) => {
    const row = document.createElement("div"), value = document.createElement("strong"), name = document.createElement("span");
    row.className = color; value.textContent = strong; name.textContent = text;
    row.append(value, name);
    return row;
  };
  const place = (x, y) => {
    tooltip.hidden = false;
    const size = tooltip.getBoundingClientRect();
    tooltip.style.left = `${x + 16 + size.width > innerWidth - 8 ? Math.max(8, x - size.width - 16) : x + 16}px`;
    tooltip.style.top = `${Math.max(8, Math.min(y - size.height / 2, innerHeight - size.height - 8))}px`;
  };

  const timeCharts = () => [...document.querySelectorAll("svg.chart-time")];
  const drawn = new WeakMap();
  const facts = (svg) => {
    let item = drawn.get(svg);
    if (!item) drawn.set(svg, item = {x: numbers(svg.dataset.x), starts: svg.dataset.starts.split(" "), plot: numbers(svg.dataset.plot), step: -1});
    return item;
  };
  const inside = (svg, clientX) => {
    const box = svg.getBoundingClientRect();
    return (clientX - box.left) * svg.viewBox.baseVal.width / box.width;
  };
  const nearest = (values, wanted) => values.reduce((best, value, index) => Math.abs(value - wanted) < Math.abs(values[best] - wanted) ? index : best, 0);
  const mark = (svg, step) => {
    const {x, plot} = facts(svg), cross = svg.querySelector(".crosshair");
    cross.toggleAttribute("hidden", step < 0);
    if (step < 0) return;
    for (const [name, value] of Object.entries({x1: x[step], x2: x[step], y1: plot[1], y2: plot[3]})) cross.setAttribute(name, value);
  };
  // read shows one step in every chart that has the same time.
  const read = (svg, step, at) => {
    const item = facts(svg);
    if (!item.x.length) return;
    item.step = Math.max(0, Math.min(step, item.x.length - 1));
    const start = item.starts[item.step];
    for (const other of timeCharts()) mark(other, other === svg ? item.step : facts(other).starts.indexOf(start));
    const row = widgetOf(svg)?.querySelectorAll(".widget-table tbody tr")[item.step];
    if (!row) return;
    const when = document.createElement("p");
    when.textContent = row.cells[0].textContent;
    const names = [...row.closest("table").tHead.rows[0].cells].map((cell) => cell.textContent);
    const series = [...svg.querySelectorAll("[data-series]")].filter((group) => !group.hasAttribute("hidden"));
    const values = series.map((group) => {
      const index = Number(group.dataset.series) + 1;
      return line(names[index], [...group.classList].find((name) => name.startsWith("color-")), row.cells[index].textContent);
    });
    if (svg.querySelector(".fill")) values.reverse();
    // Columns after the series hold extra facts, such as the usual range.
    const all = svg.querySelectorAll("[data-series]").length;
    for (let index = all + 1; index < row.cells.length; index++) if (row.cells[index].textContent.trim()) values.push(line(names[index], "", row.cells[index].textContent));
    tooltip.replaceChildren(when, ...values);
    const box = svg.getBoundingClientRect(), left = box.left + item.x[item.step] * box.width / svg.viewBox.baseVal.width;
    place(at ? at.clientX : left, at ? at.clientY : box.top + box.height / 3);
  };
  const leave = () => { tooltip.hidden = true; timeCharts().forEach((svg) => mark(svg, -1)); };

  // A drag over a time chart selects the days for the whole dashboard.
  let drag = null;
  const zoomTo = (first, last) => {
    const address = new URL(location.href), day = (text) => text.slice(0, 10);
    address.searchParams.set("range", "custom");
    address.searchParams.set("from", day(first)); address.searchParams.set("to", day(last));
    location.assign(address);
  };
  document.addEventListener("pointerdown", (event) => {
    const svg = event.target.closest?.("[data-zoom] svg.chart-time");
    if (!svg || event.button !== 0 || event.pointerType === "touch" || svg.closest(".editing")) return;
    drag = {svg, from: inside(svg, event.clientX), moved: false};
  });
  document.addEventListener("pointermove", (event) => {
    if (drag) {
      const {svg, from} = drag, {plot} = facts(svg), to = Math.max(plot[0], Math.min(inside(svg, event.clientX), plot[2]));
      if (Math.abs(to - from) > 6) {
        if (!drag.moved) {
          drag.moved = true;
          drag.box = document.createElementNS("http://www.w3.org/2000/svg", "rect");
          drag.box.setAttribute("class", "selection"); drag.box.setAttribute("y", plot[1]); drag.box.setAttribute("height", plot[3] - plot[1]);
          svg.append(drag.box);
        }
        drag.box.setAttribute("x", Math.min(from, to)); drag.box.setAttribute("width", Math.abs(to - from));
        event.preventDefault();
      }
    }
    const svg = event.target.closest?.("svg.chart-time");
    if (svg && svg.dataset.x) { read(svg, nearest(facts(svg).x, inside(svg, event.clientX)), event); return; }
    const mark = event.target.closest?.("svg.chart .tile-mark, svg.chart .flow, svg.chart rect.fill, svg.chart a");
    const title = mark?.querySelector("title");
    if (title) { tooltip.textContent = title.textContent; place(event.clientX, event.clientY); return; }
    if (!tooltip.hidden) leave();
  });
  document.addEventListener("pointerup", (event) => {
    if (!drag) return;
    const {svg, from, moved, box} = drag;
    drag = null;
    if (!moved) return;
    box.remove();
    const {x, starts} = facts(svg), ends = [nearest(x, from), nearest(x, inside(svg, event.clientX))].sort((a, b) => a - b);
    addEventListener("click", (click) => { click.preventDefault(); click.stopPropagation(); }, {capture: true, once: true});
    setTimeout(() => zoomTo(starts[ends[0]], starts[ends[1]]), 0);
  });
  document.addEventListener("dragstart", (event) => { if (event.target.closest?.("svg.chart-time")) event.preventDefault(); });

  const prepare = (root) => {
    for (const svg of root.querySelectorAll("svg.chart-time")) {
      svg.tabIndex = 0;
      svg.setAttribute("aria-label", `${svg.getAttribute("aria-label")} Use the arrow keys to read the values.`);
    }
    // The tooltip replaces the browser's own.
    for (const title of root.querySelectorAll("svg.chart a title, svg.chart .tile-mark title")) title.closest("a")?.setAttribute("aria-label", title.textContent);
  };
  document.addEventListener("keydown", (event) => {
    const svg = event.target;
    if (!(svg instanceof SVGElement) || !svg.matches("svg.chart-time")) return;
    const item = facts(svg), last = item.x.length - 1;
    const step = {ArrowLeft: item.step < 0 ? last : item.step - 1, ArrowRight: item.step + 1, Home: 0, End: last}[event.key];
    if (step !== undefined) { event.preventDefault(); read(svg, step); }
    if (event.key === "Escape") leave();
    if (event.key === "Enter" && item.step >= 0 && svg.closest("[data-zoom]")) zoomTo(item.starts[item.step], item.starts[item.step]);
  });
  document.addEventListener("focusout", (event) => { if (event.target instanceof SVGElement) leave(); });

  // Legend: a click hides a series, and a double click shows only that one.
  const applyKeys = (widget) => {
    for (const key of widget.querySelectorAll("[data-key]")) widget.querySelector(`[data-series="${key.dataset.key}"]`)?.toggleAttribute("hidden", key.getAttribute("aria-pressed") === "false");
  };
  document.addEventListener("click", (event) => {
    const key = event.target.closest("[data-key]");
    if (!key || key.tagName !== "BUTTON") return;
    const widget = widgetOf(key), keys = [...widget.querySelectorAll("[data-key]")];
    if (event.detail === 2) {
      const only = keys.every((other) => other === key || other.dataset.before === "false") && key.dataset.before === "true";
      keys.forEach((other) => other.setAttribute("aria-pressed", String(only || other === key)));
    } else {
      keys.forEach((other) => { other.dataset.before = other.getAttribute("aria-pressed"); });
      key.setAttribute("aria-pressed", String(key.getAttribute("aria-pressed") === "false"));
    }
    applyKeys(widget);
  });

  // Refreshing keeps the old chart, a little lighter, until the new one is here.
  const refresh = async (widget) => {
    const body = widget.querySelector(".widget-body");
    const address = new URL(widget.dataset.url, location.href);
    address.searchParams.set("w", widget.dataset.w); address.searchParams.set("h", widget.dataset.h);
    const slow = setTimeout(() => widget.classList.add("loading"), 300);
    try {
      const response = await fetch(address, {cache: "no-store", headers: {"X-Kubehunt-Background": "1"}, signal: AbortSignal.timeout(30000)});
      if (!response.ok) throw new Error("Unavailable");
      const part = new DOMParser().parseFromString(await response.text(), "text/html");
      const table = widget.querySelector("[data-table-toggle]")?.getAttribute("aria-pressed") === "true";
      body.replaceChildren(...part.body.childNodes);
      prepare(body);
      if (table) showTable(widget, true);
    } catch {
      const note = document.createElement("p");
      note.className = "widget-notice"; note.setAttribute("role", "alert"); note.textContent = "Refresh failed. This is the older view.";
      body.querySelector(".widget-notice")?.remove(); body.prepend(note);
    } finally { clearTimeout(slow); widget.classList.remove("loading"); }
  };
  const showTable = (widget, on) => {
    const table = widget.querySelector(".widget-table"), toggle = widget.querySelector("[data-table-toggle]");
    if (!table || !toggle) return;
    toggle.setAttribute("aria-pressed", String(on)); toggle.textContent = on ? "View as chart" : "View as table";
    table.hidden = !on;
    for (const part of widget.querySelectorAll(".widget-body > .chart-wrap, .widget-body > .legend, .widget-body > .top-list, .widget-body > .value")) part.hidden = on;
  };
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-table-toggle], [data-refresh]");
    const widget = button && widgetOf(button);
    if (!widget) return;
    button.closest(".menu")?.hidePopover();
    if (button.matches("[data-refresh]")) { if (widget.dataset.url) refresh(widget); }
    else showTable(widget, button.getAttribute("aria-pressed") !== "true");
  });

  // The server drew each chart for the last known width. Redraw it if that has
  // changed by more than text scaling can hide.
  const widgets = [...document.querySelectorAll(":is(.board:not(.editing), .overview-grid, .grid-2, .grid-3) > .widget[data-url]")];
  let timer = 0;
  const resize = new ResizeObserver((entries) => {
    for (const {target} of entries) {
      const body = target.querySelector(".widget-body"), width = Math.floor(body.clientWidth), drawnFor = Number(target.dataset.w);
      if (width > 100 && Math.abs(width - drawnFor) > drawnFor * 0.08) { target.dataset.w = width; target.dataset.redraw = "1"; }
    }
    clearTimeout(timer);
    timer = setTimeout(() => widgets.filter((widget) => widget.dataset.redraw).forEach((widget) => { delete widget.dataset.redraw; if (widget.querySelector("svg.chart")) refresh(widget); }), 200);
  });
  widgets.forEach((widget) => resize.observe(widget));
  prepare(document);

  // Long menus of values get a filter.
  for (const menu of document.querySelectorAll("[data-filterable]")) {
    const rows = [...menu.querySelectorAll("li")];
    if (rows.length < 9) continue;
    const input = document.createElement("input");
    input.type = "search"; input.placeholder = "Filter values"; input.setAttribute("aria-label", "Filter values");
    input.addEventListener("input", () => rows.forEach((row) => { row.hidden = !row.textContent.toLowerCase().includes(input.value.trim().toLowerCase()); }));
    menu.prepend(input);
  }
})();
