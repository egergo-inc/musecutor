// Dark/light theme toggle (#800). Loaded synchronously in the
// document head, before the stylesheet, so a stored choice
// applies before first paint with no theme flash. CSP
// script-src 'self' forbids an inline boot script, hence this
// separate classic script instead of a module (modules defer).
// With no stored choice the system preference decides, and
// later system changes keep applying until the toggle is used.

const THEME_KEY = "musecutor-theme";

/** @returns {"dark" | "light" | null} */
function storedTheme() {
  try {
    const value = localStorage.getItem(THEME_KEY);
    return value === "dark" || value === "light" ? value : null;
  } catch {
    return null;
  }
}

/** @returns {"dark" | "light"} */
function systemTheme() {
  return window.matchMedia("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

/** @param {"dark" | "light"} theme */
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const button = document.getElementById("themeBtn");
  if (button) {
    button.setAttribute("aria-pressed", String(theme === "dark"));
    button.title =
      theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
  }
}

applyTheme(storedTheme() ?? systemTheme());

window
  .matchMedia("(prefers-color-scheme: light)")
  .addEventListener("change", () => {
    if (storedTheme() === null) {
      applyTheme(systemTheme());
    }
  });

document.addEventListener("DOMContentLoaded", () => {
  applyTheme(storedTheme() ?? systemTheme());
  const button = document.getElementById("themeBtn");
  if (!button) {
    return;
  }
  button.addEventListener("click", () => {
    const next =
      document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // Storage unavailable; the choice still applies for
      // this page load.
    }
    applyTheme(next);
  });
});
