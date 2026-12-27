// The rule editor. Without it, the buttons still work and load the page again.
(() => {
  "use strict";
  const form = document.getElementById("rule-form"), text = document.getElementById("rule-definition"), result = document.getElementById("rule-result");
  if (!form) return;
  const place = document.getElementById("rule-place"), search = document.getElementById("field-search");
  const saved = text.value;

  const showPlace = () => {
    const before = text.value.slice(0, text.selectionStart).split("\n");
    place.hidden = false;
    place.textContent = `Line ${before.length}, column ${before.at(-1).length + 1}`;
  };
  document.addEventListener("selectionchange", () => { if (document.activeElement === text) showPlace(); });

  // A problem leads to its place in the text.
  result.addEventListener("click", (event) => {
    const link = event.target.closest("[data-line]");
    if (!link) return;
    const lines = text.value.split("\n"), line = Math.min(Number(link.dataset.line), lines.length) - 1;
    const start = lines.slice(0, line).reduce((sum, item) => sum + item.length + 1, 0);
    const at = start + Math.min(Math.max(Number(link.dataset.column) - 1, 0), lines[line].length);
    text.focus();
    text.setSelectionRange(at, start + lines[line].length);
    text.scrollTop = Math.max(0, (line - 5) * parseFloat(getComputedStyle(text).lineHeight));
  });

  let running = null;
  const check = async (button) => {
    running?.abort();
    running = new AbortController();
    const current = running, body = new URLSearchParams(new FormData(form));
    body.set("part", "result");
    result.setAttribute("aria-busy", "true");
    try {
      const response = await fetch(button.formAction + location.search, {method: "POST", body, signal: current.signal});
      if (!response.ok) throw new Error(response.status === 403 ? "You are signed out, or you cannot try rules. Keep a copy of your text, and load the page again." : "The server could not check the rule.");
      const part = new DOMParser().parseFromString(await response.text(), "text/html");
      result.replaceChildren(...part.body.childNodes);
    } catch (error) {
      if (error.name === "AbortError") return;
      const notice = document.createElement("p");
      notice.className = "notice notice-error";
      notice.setAttribute("role", "alert");
      notice.textContent = error instanceof TypeError ? "The console does not answer. Your text is still here." : error.message;
      result.replaceChildren(notice);
    }
    result.removeAttribute("aria-busy");
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches) result.scrollIntoView({behavior: "smooth", block: "nearest"});
    else result.scrollIntoView({block: "nearest"});
  };
  let leaving = false;
  form.addEventListener("submit", (event) => {
    if (!event.submitter?.formAction.endsWith("/rules/try")) { leaving = true; return; }
    event.preventDefault();
    check(event.submitter);
  });
  text.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      form.requestSubmit(form.querySelector('[formaction="/rules/try"]'));
    }
  });
  addEventListener("beforeunload", (event) => { if (!leaving && text.value !== saved) event.preventDefault(); });

  search.addEventListener("input", () => {
    const wanted = search.value.trim().toLowerCase();
    for (const field of document.querySelectorAll("[data-field]")) field.hidden = Boolean(wanted) && !field.textContent.toLowerCase().includes(wanted);
  });
})();
