// Progressive enhancement only. Every page works without JavaScript.
(function () {
  "use strict";

  function all(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  // Footer button: switch between light and dark, and remember the choice.
  function initTheme() {
    var button = document.querySelector("[data-theme-toggle]");
    if (!button) return;
    var root = document.documentElement;
    var system = window.matchMedia("(prefers-color-scheme: dark)");

    function isDark() {
      var chosen = root.getAttribute("data-theme");
      return chosen ? chosen === "dark" : system.matches;
    }
    function label() {
      button.textContent = isDark() ? "Light theme" : "Dark theme";
    }
    button.addEventListener("click", function () {
      var next = isDark() ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try {
        localStorage.setItem("assay-theme", next);
      } catch (e) {
        /* storage blocked: the choice just won't survive a reload */
      }
      label();
    });
    system.addEventListener("change", label);
    label();
    button.hidden = false;
  }

  // "Show password" reveals every password field in the same form.
  function initShowPassword() {
    all("[data-show-password]").forEach(function (box) {
      var fields = all("input[type=password]", box.form);
      box.checked = false;
      box.addEventListener("change", function () {
        fields.forEach(function (field) {
          field.type = box.checked ? "text" : "password";
        });
      });
      box.closest("label").hidden = false;
    });
  }

  // Scan form tabs. Without JavaScript all three inputs are simply visible.
  function initTabs() {
    all("[data-tabs]").forEach(function (group) {
      var list = group.querySelector("[role=tablist]");
      var tabs = all("[role=tab]", list);
      var kind = group.querySelector("input[name=input_type]");

      function select(tab) {
        tabs.forEach(function (t) {
          var on = t === tab;
          t.setAttribute("aria-selected", on ? "true" : "false");
          t.tabIndex = on ? 0 : -1;
          document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
        });
        kind.value = tab.getAttribute("data-value");
        all("[data-hide-for]", group).forEach(function (el) {
          el.hidden = el.getAttribute("data-hide-for") === kind.value;
        });
      }
      tabs.forEach(function (tab, i) {
        tab.addEventListener("click", function () {
          select(tab);
        });
        tab.addEventListener("keydown", function (e) {
          var step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
          if (!step) return;
          e.preventDefault();
          var next = tabs[(i + step + tabs.length) % tabs.length];
          next.focus();
          select(next);
        });
      });
      list.hidden = false;
      select(
        tabs.filter(function (t) {
          return t.getAttribute("data-value") === kind.value;
        })[0] || tabs[0]
      );
    });
  }

  // Results: show only the packages with the chosen verdict.
  function initFilters() {
    var filters = document.querySelector("[data-filters]");
    if (!filters) return;
    function apply() {
      var verdict = filters.querySelector("input:checked").value;
      all(".finding").forEach(function (item) {
        item.hidden = verdict !== "all" && item.getAttribute("data-verdict") !== verdict;
      });
    }
    filters.addEventListener("change", apply);
    filters.hidden = false;
    apply(); // browsers restore the chosen radio on reload
  }

  document.addEventListener("DOMContentLoaded", function () {
    initTheme();
    initShowPassword();
    initTabs();
    initFilters();
  });
})();
