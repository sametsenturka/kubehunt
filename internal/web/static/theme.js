// Runs before the first paint so that the chosen theme does not flash.
(() => {
  "use strict";
  try {
    const theme = localStorage.getItem("kubehunt.theme");
    if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
  } catch { /* Storage is optional. The system preference applies. */ }
})();
