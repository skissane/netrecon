// Copy buttons: <button data-copy="ID" hidden> copies the text of the element
// with that id. Shown only when this script runs. Without the Clipboard API
// (plain http other than localhost), it selects the text instead.
(function () {
  "use strict";

  var RESET_MS = 2000;

  function flash(button, label) {
    var original = button.dataset.label || button.textContent;
    button.dataset.label = original;
    button.textContent = label;
    window.clearTimeout(Number(button.dataset.timer || 0));
    button.dataset.timer = String(window.setTimeout(function () {
      button.textContent = original;
    }, RESET_MS));
  }

  function select(element) {
    var range = document.createRange();
    range.selectNodeContents(element);
    var selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  }

  function copy(button) {
    var source = document.getElementById(button.dataset.copy);
    if (!source) {
      return;
    }
    if (!navigator.clipboard) {
      select(source);
      flash(button, "Selected");
      return;
    }
    navigator.clipboard.writeText(source.textContent).then(
      function () {
        flash(button, "Copied");
      },
      function () {
        select(source);
        flash(button, "Copy failed");
      }
    );
  }

  function init() {
    document.querySelectorAll("button[data-copy]").forEach(function (button) {
      button.hidden = false;
      button.addEventListener("click", function () {
        copy(button);
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
