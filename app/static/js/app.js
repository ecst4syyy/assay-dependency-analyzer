// Progressive enhancement only. Every page works without JavaScript.
(function () {
  "use strict";

  function storeTheme(value) {
    try {
      if (value) localStorage.setItem("assay-theme", value);
      else localStorage.removeItem("assay-theme");
    } catch (e) {
      /* storage blocked: the choice just won't survive a reload */
    }
  }

  // Theme toggle: system -> the opposite of system -> back to system.
  function initThemeToggle() {
    var button = document.querySelector("[data-theme-toggle]");
    if (!button) return;
    var media = window.matchMedia("(prefers-color-scheme: dark)");
    var root = document.documentElement;

    function current() {
      return root.getAttribute("data-theme") || (media.matches ? "dark" : "light");
    }
    function label() {
      var next = current() === "dark" ? "light" : "dark";
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.setAttribute("title", "Switch to " + next + " theme");
      button.setAttribute("data-current", current());
    }
    button.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      var systemTheme = media.matches ? "dark" : "light";
      if (next === systemTheme) {
        root.removeAttribute("data-theme");
        storeTheme(null);
      } else {
        root.setAttribute("data-theme", next);
        storeTheme(next);
      }
      label();
    });
    media.addEventListener("change", label);
    label();
  }

  // Tabs (scan form): buttons with role=tab control panels via aria-controls.
  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach(function (group) {
      var tabs = Array.prototype.slice.call(group.querySelectorAll("[role=tab]"));
      function select(tab) {
        tabs.forEach(function (t) {
          var on = t === tab;
          t.setAttribute("aria-selected", on ? "true" : "false");
          t.tabIndex = on ? 0 : -1;
          var panel = document.getElementById(t.getAttribute("aria-controls"));
          if (panel) panel.hidden = !on;
        });
        var input = group.querySelector("input[name=input_type]");
        if (input) input.value = tab.getAttribute("data-value") || "";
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
    });
  }

  // Copy buttons: data-copy-target="#id" copies that element's text.
  function initCopyButtons() {
    document.querySelectorAll("[data-copy-target]").forEach(function (button) {
      button.hidden = false;
      button.addEventListener("click", function () {
        var source = document.querySelector(button.getAttribute("data-copy-target"));
        if (!source || !navigator.clipboard) return;
        navigator.clipboard.writeText(source.textContent.trim()).then(function () {
          var original = button.textContent;
          button.setAttribute("data-copied", "true");
          button.textContent = "Copied";
          setTimeout(function () {
            button.removeAttribute("data-copied");
            button.textContent = original;
          }, 1600);
        });
      });
    });
  }

  // Drag-and-drop upload: highlight the zone and show the chosen file name.
  function initDropzones() {
    document.querySelectorAll(".dropzone").forEach(function (zone) {
      var input = zone.querySelector("input[type=file]");
      var nameSlot = zone.querySelector(".dropzone__file");
      if (!input) return;
      function show() {
        if (nameSlot) nameSlot.textContent = input.files.length ? input.files[0].name : "";
      }
      ["dragenter", "dragover"].forEach(function (type) {
        zone.addEventListener(type, function (e) {
          e.preventDefault();
          zone.classList.add("is-dragover");
        });
      });
      ["dragleave", "drop"].forEach(function (type) {
        zone.addEventListener(type, function () {
          zone.classList.remove("is-dragover");
        });
      });
      zone.addEventListener("drop", function (e) {
        e.preventDefault();
        if (e.dataTransfer && e.dataTransfer.files.length) {
          input.files = e.dataTransfer.files;
          show();
        }
      });
      input.addEventListener("change", show);
    });
  }

  // Results filtering: verdict chips + name search, client-side.
  function initResultFilters() {
    var toolbar = document.querySelector("[data-result-filters]");
    if (!toolbar) return;
    var cards = document.querySelectorAll(".trust-card");
    var search = toolbar.querySelector("input[type=search]");
    var status = document.querySelector("[data-filter-status]");

    function apply() {
      var chosen = toolbar.querySelector("input[name=verdict]:checked");
      var verdict = chosen ? chosen.value : "all";
      var query = search ? search.value.trim().toLowerCase() : "";
      var shown = 0;
      cards.forEach(function (card) {
        var okVerdict = verdict === "all" || card.getAttribute("data-verdict") === verdict;
        var okName = !query || (card.getAttribute("data-name") || "").indexOf(query) !== -1;
        card.hidden = !(okVerdict && okName);
        if (!card.hidden) shown += 1;
      });
      if (status) status.textContent = "Showing " + shown + " of " + cards.length + " packages";
    }
    toolbar.addEventListener("change", apply);
    if (search) search.addEventListener("input", apply);
    // Browsers restore form state on back/reload, so the chips may not be on
    // "All" when the page appears. Filter once now so cards and chips agree.
    apply();
  }

  document.addEventListener("DOMContentLoaded", function () {
    initThemeToggle();
    initTabs();
    initCopyButtons();
    initDropzones();
    initResultFilters();
  });
})();
