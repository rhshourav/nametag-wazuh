// NameTag · Created by rhshourav
// Small enhancements only. Every page works without JavaScript.
(function () {
  "use strict";
  var root = document.documentElement;

  function effectiveTheme() {
    var t = root.getAttribute("data-theme");
    if (t) return t;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  document.addEventListener("click", function (ev) {
    var toggle = ev.target.closest("[data-theme-toggle]");
    if (toggle) {
      var next = effectiveTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("nametag-theme", next); } catch (e) { /* ignore */ }
      return;
    }
    var pw = ev.target.closest("[data-toggle-password]");
    if (pw) {
      var input = document.getElementById(pw.getAttribute("data-toggle-password"));
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      pw.textContent = show ? "Hide" : "Show";
      pw.setAttribute("aria-pressed", show ? "true" : "false");
    }
    var menu = document.querySelector("details.account[open]");
    if (menu && !ev.target.closest("details.account")) menu.removeAttribute("open");
  });

  // Tidy a MAC address as soon as the person leaves the box (only when it is a complete address).
  document.addEventListener("focusout", function (ev) {
    var el = ev.target;
    if (!el.matches || !el.matches("input[data-mac]")) return;
    var hex = el.value.replace(/[^0-9a-fA-F]/g, "");
    if (hex.length === 12 && /^[0-9a-fA-F:.\- ]+$/.test(el.value.trim()))
      el.value = hex.toUpperCase().match(/.{2}/g).join("-");
  });

  document.addEventListener("change", function (ev) {
    if (ev.target.matches("select[data-autosubmit]")) ev.target.form.submit();
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      var menu = document.querySelector("details.account[open]");
      if (menu) { menu.removeAttribute("open"); menu.querySelector("summary").focus(); }
    }
  });
})();
