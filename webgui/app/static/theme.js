(function () {
  "use strict";

  var STORAGE_KEY = "scutarius-theme";
  var DESIGN_KEY = "scutarius-design";
  var DESIGNS = ["ops", "nightwatch", "daylight", "ironclad", "terra"];
  var root = document.documentElement;

  function validMode(value) {
    return value === "light" || value === "dark";
  }

  function validDesign(value) {
    for (var i = 0; i < DESIGNS.length; i += 1) {
      if (DESIGNS[i] === value) return true;
    }
    return false;
  }

  function savedTheme() {
    try {
      var value = window.localStorage.getItem(STORAGE_KEY);
      if (validMode(value)) return value;
    } catch (err) { /* localStorage may be blocked */ }
    return null;
  }

  function savedDesign() {
    try {
      var value = window.localStorage.getItem(DESIGN_KEY);
      if (validDesign(value)) return value;
    } catch (err) { /* localStorage may be blocked */ }
    return "ops";
  }

  function systemTheme() {
    try {
      if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
        return "light";
      }
    } catch (err) { /* ignore */ }
    return "dark";
  }

  function currentMode() {
    var value = root.getAttribute("data-theme");
    return validMode(value) ? value : "dark";
  }

  function currentDesign() {
    var value = root.getAttribute("data-design");
    return validDesign(value) ? value : "ops";
  }

  function isEnglish() {
    return (root.getAttribute("lang") || "de").toLowerCase().indexOf("en") === 0;
  }

  function applyTheme(mode, design) {
    root.setAttribute("data-theme", mode === "light" ? "light" : "dark");
    root.setAttribute("data-design", validDesign(design) ? design : "ops");
    root.style.colorScheme = mode === "light" ? "light" : "dark";
    updateControls();
  }

  function updateControls() {
    var mode = currentMode();
    var design = currentDesign();
    var english = isEnglish();
    var label = mode === "light"
      ? (english ? "Switch to dark mode" : "Zum Dunkelmodus wechseln")
      : (english ? "Switch to light mode" : "Zum Hellmodus wechseln");
    var toggles = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < toggles.length; i += 1) {
      toggles[i].setAttribute("aria-label", label);
      toggles[i].setAttribute("title", label);
      toggles[i].setAttribute("aria-pressed", mode === "light" ? "true" : "false");
    }
    var selects = document.querySelectorAll("[data-design-select]");
    for (var s = 0; s < selects.length; s += 1) {
      selects[s].value = design;
    }
    var picks = document.querySelectorAll("[data-theme-pick]");
    for (var p = 0; p < picks.length; p += 1) {
      var node = picks[p];
      var active = node.getAttribute("data-design") === design && node.getAttribute("data-mode") === mode;
      node.setAttribute("aria-pressed", active ? "true" : "false");
      if (active) node.classList.add("is-selected");
      else node.classList.remove("is-selected");
    }
    var cards = document.querySelectorAll("[data-theme-card]");
    for (var c = 0; c < cards.length; c += 1) {
      var card = cards[c];
      var selected = card.getAttribute("data-theme-card") === design;
      card.setAttribute("data-active", selected ? "true" : "false");
    }
  }

  function setMode(mode, persist) {
    if (persist) {
      try { window.localStorage.setItem(STORAGE_KEY, mode); } catch (err) { /* ignore */ }
    }
    applyTheme(mode, currentDesign());
    try {
      document.dispatchEvent(new CustomEvent("themechange", { detail: { mode: mode, design: currentDesign() } }));
    } catch (err) { /* ignore */ }
  }

  function setDesign(design, persist) {
    var next = validDesign(design) ? design : "ops";
    if (persist) {
      try { window.localStorage.setItem(DESIGN_KEY, next); } catch (err) { /* ignore */ }
    }
    applyTheme(currentMode(), next);
    try {
      document.dispatchEvent(new CustomEvent("themechange", { detail: { mode: currentMode(), design: next } }));
    } catch (err) { /* ignore */ }
  }

  function setTheme(design, mode, persist) {
    var nextDesign = validDesign(design) ? design : "ops";
    var nextMode = validMode(mode) ? mode : "dark";
    if (persist) {
      try {
        window.localStorage.setItem(DESIGN_KEY, nextDesign);
        window.localStorage.setItem(STORAGE_KEY, nextMode);
      } catch (err) { /* ignore */ }
    }
    applyTheme(nextMode, nextDesign);
    try {
      document.dispatchEvent(new CustomEvent("themechange", { detail: { mode: nextMode, design: nextDesign } }));
    } catch (err) { /* ignore */ }
  }

  // Apply before first paint (script is loaded in <head>).
  applyTheme(savedTheme() || systemTheme(), savedDesign());

  document.addEventListener("DOMContentLoaded", function () {
    updateControls();
    var toggles = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < toggles.length; i += 1) {
      toggles[i].addEventListener("click", function () {
        setMode(currentMode() === "light" ? "dark" : "light", true);
      });
    }
    var selects = document.querySelectorAll("[data-design-select]");
    for (var s = 0; s < selects.length; s += 1) {
      selects[s].addEventListener("change", function () {
        setDesign(this.value, true);
      });
    }
    var picks = document.querySelectorAll("[data-theme-pick]");
    for (var p = 0; p < picks.length; p += 1) {
      picks[p].addEventListener("click", function () {
        setTheme(this.getAttribute("data-design"), this.getAttribute("data-mode"), true);
      });
    }
  });

  // Follow OS theme changes only while the user has not chosen explicitly.
  try {
    if (window.matchMedia) {
      var media = window.matchMedia("(prefers-color-scheme: light)");
      var onChange = function () {
        if (!savedTheme()) setMode(systemTheme(), false);
      };
      if (media.addEventListener) media.addEventListener("change", onChange);
      else if (media.addListener) media.addListener(onChange);
    }
  } catch (err) { /* ignore */ }
})();
