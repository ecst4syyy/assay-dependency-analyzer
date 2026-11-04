// Runs in <head> before the page paints, so a saved dark theme doesn't flash white.
(function () {
  try {
    var saved = localStorage.getItem("assay-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (e) {
    // Storage can be blocked (private windows, strict settings). The system theme still applies.
  }
})();
