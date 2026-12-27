// The search box of a list suggests fields and values, and every value
// in the table gets a menu. Both only write the query text that a person can type.
(() => {
  "use strict";
  const input = document.getElementById("page-search"), list = document.getElementById("query-suggestions");
  if (!input) return; // The list has no data yet.
  const fields = JSON.parse(document.getElementById("query-fields").textContent || "[]");
  const form = input.form, known = new Map();
  let items = [], selected = -1, asked = 0;

  const quote = (value) => /^[\p{L}\p{N}_./@*-]+$/u.test(value) && !/^(AND|OR|NOT)$/.test(value) && !value.startsWith("-") ? value : `"${value.replace(/(["\\])/g, "\\$1")}"`;
  const valuesOf = async (field) => {
    if (field.Values?.length) return field.Values;
    if (!known.has(field.Name)) {
      known.set(field.Name, fetch(`${form.dataset.suggest}?field=${encodeURIComponent(field.Name)}`, {headers: {"X-Kubehunt-Background": "1"}}).then((response) => response.ok ? response.json() : []).catch(() => []));
    }
    return known.get(field.Name);
  };
  // word is the part of the query around the cursor.
  const word = () => {
    const end = input.selectionStart, before = input.value.slice(0, end), quoted = before.match(/[\w.]+:\(?(?:[^()"]*\sOR\s)?"[^"]*$/);
    const text = quoted ? quoted[0] : before.match(/[^\s()]*$/)[0];
    return {start: end - text.length, end, text};
  };
  const close = () => { list.hidden = true; items = []; selected = -1; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant"); };
  const select = (index) => {
    selected = (index + items.length) % items.length;
    [...list.children].forEach((row, position) => row.setAttribute("aria-selected", String(position === selected)));
    input.setAttribute("aria-activedescendant", `suggestion-${selected}`);
    list.children[selected].scrollIntoView({block: "nearest"});
  };
  const accept = (item) => {
    const {start, end} = word();
    input.setRangeText(item.insert, start, end, "end");
    input.focus();
    if (item.insert.endsWith(":")) suggest(); else close();
  };
  const suggest = async () => {
    const request = ++asked, {text} = word();
    const [, sign, name, rest] = text.match(/^(-?)([\w.]+):(.*)$/) || [];
    let found = [];
    if (name) {
      const field = fields.find((item) => item.Name === name.toLowerCase());
      if (field) {
        const typed = rest.replace(/^"|"$/g, "").toLowerCase();
        found = (await valuesOf(field)).filter((value) => value.toLowerCase().includes(typed)).map((value) => ({label: value, note: field.Label, insert: `${sign}${field.Name}:${quote(value)} `}));
      }
    } else {
      const sign = text.startsWith("-") ? "-" : "", typed = text.slice(sign.length).toLowerCase();
      found = fields.filter((field) => field.Name.includes(typed) || typed && field.Label.toLowerCase().includes(typed)).map((field) => ({label: `${field.Name}:`, note: field.Help, insert: `${sign}${field.Name}:`}));
    }
    if (request !== asked) return;
    items = found.slice(0, 50);
    if (!items.length) { close(); return; }
    list.replaceChildren(...items.map((item, index) => {
      const row = document.createElement("li"), note = document.createElement("span");
      row.id = `suggestion-${index}`; row.setAttribute("role", "option"); row.setAttribute("aria-selected", "false");
      row.textContent = item.label; note.textContent = item.note; row.append(note);
      row.addEventListener("pointerdown", (event) => { event.preventDefault(); accept(item); });
      return row;
    }));
    selected = -1; list.hidden = false; input.setAttribute("aria-expanded", "true"); input.removeAttribute("aria-activedescendant");
  };
  form.addEventListener("submit", () => { input.value = input.value.trim(); });
  input.addEventListener("input", suggest);
  input.addEventListener("focus", suggest);
  input.addEventListener("click", suggest);
  input.addEventListener("blur", () => { asked++; close(); });
  input.addEventListener("keydown", (event) => {
    if (list.hidden) { if (event.key === "ArrowDown") { event.preventDefault(); suggest(); } return; }
    if (event.key === "ArrowDown") { event.preventDefault(); select(selected + 1); }
    if (event.key === "ArrowUp") { event.preventDefault(); select(selected < 0 ? items.length - 1 : selected - 1); }
    if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); asked++; close(); }
    if ((event.key === "Enter" || event.key === "Tab") && selected >= 0) { event.preventDefault(); accept(items[selected]); }
  });

  // One menu serves all cells.
  const cells = [...document.querySelectorAll("td[data-field]")];
  if (!cells.length) return;
  const menu = document.createElement("div");
  menu.id = "cell-menu"; menu.className = "menu"; menu.popover = "auto";
  const actions = document.createElement("ul");
  menu.append(actions); document.body.append(menu);
  const go = (term) => {
    const current = input.defaultValue.trim();
    input.value = !current ? term : / OR /.test(current) ? `(${current}) ${term}` : `${current} ${term}`;
    form.requestSubmit();
  };
  for (const cell of cells) {
    const button = document.createElement("button"), {field, value} = cell.dataset;
    button.type = "button"; button.className = "info cell-menu"; button.textContent = "⋮"; button.setAttribute("aria-label", `Actions for ${value}`);
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      const term = `${field}:${quote(value)}`;
      actions.replaceChildren(...[["Only this", () => go(term)], ["Exclude", () => go(`-${term}`)], ["Copy", () => navigator.clipboard.writeText(value).catch(() => {})]].map(([label, run]) => {
        const row = document.createElement("li"), action = document.createElement("button");
        action.type = "button"; action.className = "menu-item"; action.textContent = label;
        action.addEventListener("click", () => { menu.hidePopover(); run(); });
        row.append(action);
        return row;
      }));
      menu.anchor = button; menu.showPopover();
    });
    cell.append(button);
  }
})();
