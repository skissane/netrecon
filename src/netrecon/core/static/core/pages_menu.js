// Closes the top bar's Pages menu (a <details>, so it works without
// JavaScript) on a click outside it or on Escape.
(function () {
  "use strict";

  function menus() {
    return document.querySelectorAll("details[data-pages-menu][open]");
  }

  document.addEventListener("click", function (event) {
    menus().forEach(function (menu) {
      if (!menu.contains(event.target)) {
        menu.open = false;
      }
    });
  });

  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") {
      return;
    }
    menus().forEach(function (menu) {
      menu.open = false;
      menu.querySelector("summary").focus();
    });
  });
})();
