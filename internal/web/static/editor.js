// The dashboard editor. It changes a copy of the definition, asks the server to
// draw each widget, and saves only when the person says so.
(() => {
  "use strict";
  const root = document.getElementById("editor"), byID = (id) => document.getElementById(id);
  if (!root) return;
  const catalog = JSON.parse(root.dataset.catalog), key = root.dataset.key;
  const token = document.querySelector('meta[name="csrf-token"]').content;
  let board = JSON.parse(root.dataset.definition), version = Number(root.dataset.version), saved = "", selected = null, past = [];
  const canvas = byID("canvas"), side = byID("widget-form"), status = byID("editor-status"), columns = 12;
  const kindOf = (widget) => catalog.kinds.find((kind) => kind.type === widget.type);
  const metric = (name) => catalog.metrics.find((item) => item.value === name);
  board.widgets ||= [];

  const element = (tag, attributes = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attributes)) {
      if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
      else if (name in node && name !== "list") node[name] = value;
      else node.setAttribute(name, value);
    }
    node.append(...children);
    return node;
  };
  const say = (text, bad) => { status.hidden = !text; status.textContent = text; status.classList.toggle("notice-error", Boolean(bad)); };
  const state = () => JSON.stringify([board, byID("board-shared").checked]);
  const remember = () => { past.push(JSON.stringify(board)); if (past.length > 50) past.shift(); };
  const post = async (address, body) => {
    const response = await fetch(address, {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": token}, body: JSON.stringify(body)});
    const text = await response.text();
    if (!response.ok) {
      let message = "The server did not accept this.";
      try { const answer = JSON.parse(text); message = answer.detail || answer.error || message; } catch { message = text.length < 300 && !text.includes("<") ? text.trim() : message; }
      throw new Error(message);
    }
    return text;
  };

  // Widgets never overlap: the moved one keeps its place, and the others go down.
  const overlap = (a, b) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
  const settle = (first) => {
    const placed = [];
    const order = board.widgets.toSorted((a, b) => (b === first) - (a === first) || a.y - b.y || a.x - b.x);
    for (const widget of order) {
      while (placed.some((other) => overlap(widget, other))) widget.y++;
      placed.push(widget);
    }
    // Then everything moves up as far as it can.
    for (const widget of board.widgets.toSorted((a, b) => a.y - b.y || a.x - b.x)) {
      while (widget.y > 0) {
        widget.y--;
        if (board.widgets.some((other) => other !== widget && overlap(widget, other))) { widget.y++; break; }
      }
    }
    board.widgets.sort((a, b) => a.y - b.y || a.x - b.x);
  };

  const drawn = new Map();
  const draw = async (widget, card) => {
    const body = card.querySelector(".widget-body");
    if (!body) return;
    const width = Math.floor(card.clientWidth - 32), height = widget.height * catalog.Row + (widget.height - 1) * catalog.Gap - catalog.Extra;
    const {x, y, title, ...content} = widget, wanted = JSON.stringify([content, width, board.range, board.compare]);
    const old = drawn.get(widget.id);
    if (old?.wanted === wanted) { body.replaceChildren(...old.nodes); return; }
    if (old) body.replaceChildren(...old.nodes);
    try {
      const page = new DOMParser().parseFromString(await post("/dashboards/preview", {widget, range: board.range || "", compare: Boolean(board.compare), w: width, h: height}), "text/html");
      const nodes = [...page.body.childNodes];
      drawn.set(widget.id, {wanted, nodes});
      if (card.isConnected) body.replaceChildren(...nodes);
    } catch (error) {
      body.replaceChildren(element("p", {className: "state"}, error.message));
    }
  };
  const position = (card, widget) => {
    card.style.gridColumn = `${widget.x + 1} / span ${widget.width}`;
    card.style.gridRow = `${widget.y + 1} / span ${widget.height}`;
  };
  const cardOf = (id) => canvas.querySelector(`[data-id="${CSS.escape(id)}"]`);
  const render = (focus) => {
    canvas.replaceChildren(...board.widgets.map((widget) => {
      const label = widget.title || kindOf(widget).label;
      const card = element("section", {className: `widget${widget.type === "section" ? " widget-section" : ""}${widget.id === selected ? " selected" : ""}`, tabIndex: 0, "aria-label": `${label}, column ${widget.x + 1}, row ${widget.y + 1}, ${widget.width} wide, ${widget.height} high`, "data-id": widget.id},
        element("header", {}, element("h2", {}, label)));
      if (widget.type !== "section") card.append(element("div", {className: "widget-body"}));
      card.append(element("span", {className: "resize-handle", "aria-hidden": "true"}));
      position(card, widget);
      return card;
    }));
    if (!board.widgets.length) canvas.append(element("p", {className: "empty"}, "Choose “Add widget” to begin."));
    for (const widget of board.widgets) draw(widget, cardOf(widget.id));
    if (focus) cardOf(focus)?.focus({preventScroll: true});
  };
  const find = (id) => board.widgets.find((widget) => widget.id === id);

  const move = (widget, x, y, width, height) => {
    widget.width = Math.max(1, Math.min(width, columns)); widget.height = Math.max(1, Math.min(height, 16));
    widget.x = Math.max(0, Math.min(x, columns - widget.width)); widget.y = Math.max(0, y);
  };
  canvas.addEventListener("keydown", (event) => {
    const widget = find(event.target.dataset.id);
    if (!widget) return;
    const step = {ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1]}[event.key];
    if (step) {
      event.preventDefault(); remember();
      if (event.shiftKey) move(widget, widget.x, widget.y, widget.width + step[0], widget.height + step[1]);
      else {
        // Up trades places with the widget above, because everything moves up.
        const above = step[1] < 0 ? board.widgets.filter((other) => other !== widget && other.y < widget.y && other.x < widget.x + widget.width && widget.x < other.x + other.width) : [];
        const target = above.length ? Math.max(...above.map((other) => other.y)) : widget.y + step[1];
        const below = step[1] > 0 ? board.widgets.filter((other) => other !== widget && other.y >= widget.y + widget.height && other.x < widget.x + widget.width && widget.x < other.x + other.width) : [];
        if (below.length) { const next = below.reduce((a, b) => a.y <= b.y ? a : b); next.y = widget.y; widget.y += next.height; settle(next); render(widget.id); say(`Moved to column ${widget.x + 1}, row ${widget.y + 1}.`); return; }
        move(widget, widget.x + step[0], step[1] ? target : widget.y, widget.width, widget.height);
      }
      settle(widget); render(widget.id);
      say(`Column ${widget.x + 1}, row ${widget.y + 1}, ${widget.width} wide, ${widget.height} high.`);
    }
    if (event.key === "Enter") { event.preventDefault(); choose(widget.id); side.querySelector("input, select, textarea")?.focus(); }
    if (event.key === "Delete" || event.key === "Backspace") { event.preventDefault(); remove(widget); }
  });
  canvas.addEventListener("pointerdown", (event) => {
    const card = event.target.closest(".widget"), widget = card && find(card.dataset.id);
    if (!widget || event.button !== 0) return;
    event.preventDefault(); card.focus({preventScroll: true});
    const cell = (canvas.clientWidth - 16 + catalog.Gap) / columns, row = catalog.Row + catalog.Gap, resizing = event.target.matches(".resize-handle");
    const from = {x: event.clientX, y: event.clientY + scrollY, ...{wx: widget.x, wy: widget.y, w: widget.width, h: widget.height}}, before = JSON.stringify(board);
    let moved = false;
    const onMove = (at) => {
      const dx = Math.round((at.clientX - from.x) / cell), dy = Math.round((at.clientY + scrollY - from.y) / row);
      if (!moved && Math.abs(at.clientX - from.x) + Math.abs(at.clientY + scrollY - from.y) < 6) return;
      moved = true; card.classList.add("moving");
      board = JSON.parse(before);
      const current = find(card.dataset.id);
      if (resizing) move(current, from.wx, from.wy, from.w + dx, from.h + dy); else move(current, from.wx + dx, from.wy + dy, from.w, from.h);
      settle(current);
      for (const item of board.widgets) position(cardOf(item.id), item);
    };
    const onEnd = () => {
      removeEventListener("pointermove", onMove); removeEventListener("pointerup", onEnd); removeEventListener("pointercancel", onEnd);
      if (moved && JSON.stringify(board) !== before) { past.push(before); render(card.dataset.id); } else card.classList.remove("moving");
      if (!moved) choose(card.dataset.id);
    };
    addEventListener("pointermove", onMove); addEventListener("pointerup", onEnd); addEventListener("pointercancel", onEnd);
  });

  const remove = (widget) => {
    remember(); board.widgets = board.widgets.filter((other) => other !== widget); selected = null; side.hidden = true;
    settle(); render();
    say("Widget removed. "); status.append(element("button", {type: "button", className: "link-button", onclick: undo}, "Undo"));
  };
  const undo = () => { if (!past.length) return; board = JSON.parse(past.pop()); if (!find(selected)) { selected = null; side.hidden = true; } settings(); render(selected); if (selected) choose(selected); say("Undone."); };

  // The form shows only the settings that the kind of widget uses.
  const field = (label, control, help) => element("label", {}, label, control, ...(help ? [element("span", {className: "hint"}, help)] : []));
  const picker = (options, value, change) => {
    const control = element("select", {onchange: () => change(control.value)}, ...options.map((option) => element("option", {value: option.value}, option.label)));
    control.value = value ?? "";
    return control;
  };
  const choose = (id) => {
    selected = id;
    canvas.querySelectorAll(".widget").forEach((card) => card.classList.toggle("selected", card.dataset.id === id));
    const widget = find(id), kind = kindOf(widget);
    const change = (apply) => { remember(); apply(); render(); choose(id); };
    const text = (name, long) => { const control = element(long ? "textarea" : "input", {value: widget[name] || "", maxLength: long ? 4000 : 100, onchange: () => change(() => { widget[name] = control.value; })}); if (long) control.rows = 6; return control; };
    const parts = [element("h2", {}, kind.label, element("button", {type: "button", className: "info", "aria-label": "Close settings", onclick: () => { selected = null; side.hidden = true; render(id); }}, "×")), element("p", {className: "hint"}, kind.help), field("Title", text("title"))];
    if (widget.type === "note" || widget.type === "section") parts.push(field("Text", text("text", widget.type === "note"), widget.type === "note" ? "Start a line with # for a heading, or with - for a list." : ""));
    for (let index = 0; index < kind.metrics; index++) {
      const chosen = widget.metrics || [];
      if (index > chosen.length || kind.type === "scatter" && index > 1) break;
      const options = catalog.metrics.map((item) => ({value: item.value, label: item.label}));
      if (index > 0 && kind.type !== "scatter") options.unshift({value: "", label: "None"});
      parts.push(field(kind.metrics > 1 ? `Number ${index + 1}` : "Number", picker(options, chosen[index], (value) => change(() => { const next = [...chosen]; next[index] = value; widget.metrics = next.filter(Boolean); })), chosen[index] ? metric(chosen[index])?.help : ""));
    }
    const [fewest, most] = kind.groups, groups = widget.groups || [], choices = widget.type === "distribution" ? catalog.spread : catalog.groups;
    for (let index = 0; index < most && index <= Math.max(groups.length, fewest - 1); index++) {
      parts.push(field(most > 1 ? `Group ${index + 1}` : "Group by", picker([...(index >= fewest ? [{value: "", label: "None"}] : []), ...choices], groups[index], (value) => change(() => { const next = [...groups]; next[index] = value; widget.groups = next.filter(Boolean); }))));
    }
    if (kind.query) {
      const control = element("input", {className: "mono", value: widget.query || "", maxLength: 2000, spellcheck: false, placeholder: "severity:critical", onchange: () => change(() => { widget.query = control.value.trim(); })});
      parts.push(field("Only findings that match", control, "Uses the same query language as the findings page."));
    }
    if (widget.type === "timeseries") {
      parts.push(field("Draw as", picker([{value: "line", label: "Lines"}, {value: "area", label: "Areas"}, {value: "bars", label: "Bars"}], widget.display || "line", (value) => change(() => { widget.display = value; }))));
      for (const [name, label] of [["usual", "Show the usual range"], ["changes", "Mark cluster changes"]]) {
        const control = element("input", {type: "checkbox", checked: Boolean(widget[name]), onchange: () => change(() => { widget[name] = control.checked; })});
        parts.push(element("label", {className: "check"}, control, label));
      }
    }
    if (most > 0 && widget.type !== "distribution" || widget.type === "findings" || widget.type === "changes") {
      const control = element("input", {type: "number", min: 1, max: 50, value: widget.limit || "", placeholder: "Default", onchange: () => change(() => { widget.limit = Number(control.value) || 0; })});
      parts.push(field("Most entries", control));
    }
    if (widget.type === "gauge") {
      const control = element("input", {type: "number", min: 0, max: 100, value: widget.goal ?? "", onchange: () => change(() => { if (control.value === "") delete widget.goal; else widget.goal = Number(control.value); })});
      parts.push(field("Goal, in percent", control));
    }
    parts.push(element("div", {className: "actions"},
      element("button", {type: "button", className: "secondary-button", onclick: () => { remember(); const copy = {...structuredClone(widget), id: newID(), y: widget.y + widget.height}; board.widgets.push(copy); settle(copy); render(copy.id); choose(copy.id); }}, "Duplicate"),
      element("button", {type: "button", className: "danger-button", onclick: () => remove(widget)}, "Remove")));
    side.replaceChildren(element("div", {className: "stack"}, ...parts)); side.hidden = false;
  };
  const newID = () => { let number = board.widgets.length + 1; while (find(`w${number}`)) number++; return `w${number}`; };

  byID("add-widget").append(element("div", {className: "kinds"}, ...catalog.kinds.map((kind) => element("button", {type: "button", onclick: () => {
    byID("add-widget").hidePopover();
    if (board.widgets.length >= catalog.max) { say(`A dashboard has at most ${catalog.max} widgets.`, true); return; }
    remember();
    const widget = {id: newID(), type: kind.type, title: kind.type === "section" ? "New section" : kind.label, x: 0, y: Math.max(0, ...board.widgets.map((other) => other.y + other.height)), width: kind.width, height: kind.height};
    const defaults = {gauge: ["score"], scatter: ["open", "risk"]}[kind.type] || ["open"];
    if (kind.metrics) widget.metrics = defaults.map((name) => metric(name) ? name : catalog.metrics[0].value);
    if (kind.groups[0]) widget.groups = (kind.type === "distribution" ? ["age"] : ["severity", "source", "namespace", "category"].slice(0, kind.groups[0]));
    if (kind.type === "note") widget.text = "Write here.";
    board.widgets.push(widget); settle(); render(widget.id); choose(widget.id);
    cardOf(widget.id).scrollIntoView({block: "nearest"});
  }}, kind.label, element("span", {}, kind.help)))));

  const title = byID("board-title"), description = byID("board-description"), range = byID("board-range"), compare = byID("board-compare"), shared = byID("board-shared"), variables = byID("board-variables");
  range.append(...catalog.ranges.map((item) => element("option", {value: item.value}, item.label)));
  const settings = () => {
    title.value = board.title; description.value = board.description || ""; compare.checked = Boolean(board.compare); range.value = board.range || "30d";
    variables.querySelectorAll("input").forEach((box) => { box.checked = (board.variables || []).includes(box.value); });
  };
  variables.append(element("ul", {}, ...catalog.facets.map((item) => element("li", {}, element("label", {className: "check"}, element("input", {type: "checkbox", value: item.value, onchange: () => { remember(); board.variables = [...variables.querySelectorAll("input:checked")].map((box) => box.value); }}), item.label)))));
  shared.checked = root.dataset.shared === "true"; shared.closest("label").hidden = root.dataset.canShare !== "true";
  title.addEventListener("change", () => { remember(); board.title = title.value.trim(); });
  description.addEventListener("change", () => { remember(); board.description = description.value.trim(); });
  range.addEventListener("change", () => { remember(); board.range = range.value; render(); });
  compare.addEventListener("change", () => { remember(); board.compare = compare.checked; render(); });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "z" && !event.target.matches("input, textarea")) { event.preventDefault(); undo(); }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") { event.preventDefault(); byID("save-board").click(); }
  });

  byID("save-board").addEventListener("click", async () => {
    document.activeElement?.blur();
    if (!title.reportValidity()) return;
    try {
      ({version} = JSON.parse(await post(`/dashboards/${key}`, {definition: board, version, shared: shared.checked})));
      saved = state(); location.assign(root.dataset.cancel);
    } catch (error) { say(error.message, true); }
  });
  addEventListener("beforeunload", (event) => { if (state() !== saved) event.preventDefault(); });
  let timer = 0, width = canvas.clientWidth;
  new ResizeObserver(() => { if (Math.abs(canvas.clientWidth - width) < 24) return; width = canvas.clientWidth; clearTimeout(timer); timer = setTimeout(() => render(), 200); }).observe(canvas);
  settings(); settle(); saved = state(); render();
})();
