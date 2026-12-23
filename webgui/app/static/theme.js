(function () {
  "use strict";

  var STORAGE_KEY = "scutarius-theme";
  var root = document.documentElement;

  function savedTheme() {
    try {
      var value = window.localStorage.getItem(STORAGE_KEY);
      if (value === "light" || value === "dark") return value;
    } catch (err) { /* localStorage may be blocked */ }
    return null;
  }

  function systemTheme() {
    try {
      if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
        return "light";
      }
    } catch (err) { /* ignore */ }
    return "dark";
  }

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    root.style.colorScheme = theme;
    updateButtons(theme);
  }

  function updateButtons(theme) {
    var isEnglish = (root.getAttribute("lang") || "de").toLowerCase().indexOf("en") === 0;
    var nodes = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < nodes.length; i += 1) {
      var node = nodes[i];
      var label = theme === "light"
        ? (isEnglish ? "Switch to dark mode" : "Zum Dunkelmodus wechseln")
        : (isEnglish ? "Switch to light mode" : "Zum Hellmodus wechseln");
      node.setAttribute("aria-label", label);
      node.setAttribute("title", label);
      node.setAttribute("aria-pressed", theme === "light" ? "true" : "false");
    }
  }

  function setTheme(theme, persist) {
    if (persist) {
      try { window.localStorage.setItem(STORAGE_KEY, theme); } catch (err) { /* ignore */ }
    }
    applyTheme(theme);
    try {
      document.dispatchEvent(new CustomEvent("themechange", { detail: theme }));
    } catch (err) { /* ignore */ }
  }

  // Apply before first paint (script is loaded in <head>).
  applyTheme(savedTheme() || systemTheme());

  document.addEventListener("DOMContentLoaded", function () {
    updateButtons(root.getAttribute("data-theme") || "dark");
    var nodes = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < nodes.length; i += 1) {
      nodes[i].addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
        setTheme(next, true);
      });
    }
  });

  // Follow OS theme changes only while the user has not chosen explicitly.
  try {
    if (window.matchMedia) {
      var media = window.matchMedia("(prefers-color-scheme: light)");
      var onChange = function () {
        if (!savedTheme()) setTheme(systemTheme(), false);
      };
      if (media.addEventListener) media.addEventListener("change", onChange);
      else if (media.addListener) media.addListener(onChange);
    }
  } catch (err) { /* ignore */ }
})();
