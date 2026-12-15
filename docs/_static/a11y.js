// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Martin J. Gallagher

// Code blocks and wide tables scroll: let the keyboard reach them (WCAG
// 2.1.1; PAF-033). The theme wraps its tables in a scrolling box only after
// the page has loaded, so this also watches for boxes added later.
(function () {
  var BOXES = ".highlight pre, .wy-table-responsive";
  function reach(el) {
    var scrolls = el.scrollWidth > el.clientWidth || el.scrollHeight > el.clientHeight;
    if (scrolls && !el.hasAttribute("tabindex")) {
      el.setAttribute("tabindex", "0");
    }
  }
  function all() {
    document.querySelectorAll(BOXES).forEach(reach);
  }
  document.addEventListener("DOMContentLoaded", function () {
    all();
    new MutationObserver(all).observe(document.body, { childList: true, subtree: true });
  });
})();
