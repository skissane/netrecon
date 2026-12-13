// Coordinates /healthz/ polling with htmx status polling on /admin/upgrade/.
// Tracks "down for Ns" on 502/503/504 or dropped connections, fails after the
// duration-derived threshold, requires both /healthz/ target SHA and host
// status "ok" to complete a watched run, and reloads on CF Access or session
// expiry (401/403).
(function () {
  "use strict";

  var HEX_SHA = /^[0-9a-f]{7,40}$/;

  function sameCommit(left, right) {
    var a = (left || "").trim().toLowerCase();
    var b = (right || "").trim().toLowerCase();
    if (!HEX_SHA.test(a) || !HEX_SHA.test(b)) {
      return false;
    }
    return a.indexOf(b) === 0 || b.indexOf(a) === 0;
  }

  function init() {
    var live = document.getElementById("upgrade-live");
    if (!live) {
      return;
    }

    var healthzUrl = live.dataset.healthzUrl || "/healthz/";
    var statusUrl = live.dataset.statusUrl || "/admin/upgrade/status/";
    var downThreshold = parseInt(live.dataset.downThreshold || "180", 10);
    var pollSeconds = Math.max(1, parseInt(live.dataset.pollSeconds || "2", 10));

    var downSince = null;
    var downTimer = null;
    var recoveryTimer = null;
    var terminalFailed = false;
    var wasNearBottom = true;
    // Only a run this page watched is checked against /healthz/; an old "ok"
    // may predate a later upgrade from the command line.
    var watched = false;

    function statusEl() {
      return document.getElementById("upgrade-status");
    }

    function isActive() {
      var el = statusEl();
      return Boolean(el && el.dataset.active === "1");
    }

    function setUiState(state, message) {
      var el = statusEl();
      if (el) {
        el.dataset.state = state;
      }
      var badge = document.getElementById("upgrade-badge");
      if (badge) {
        badge.textContent = state;
        badge.className = "upgrade-badge upgrade-badge-" + state;
      }
      var summary = document.getElementById("upgrade-summary");
      if (summary) {
        summary.textContent = message;
      }
    }

    function setHealthzCommit(commit) {
      if (!commit) {
        return;
      }
      var el = document.getElementById("upgrade-healthz-commit");
      if (el) {
        el.textContent = commit.slice(0, 7);
        el.title = commit;
      }
    }

    function stopPolling() {
      if (downTimer !== null) {
        clearInterval(downTimer);
        downTimer = null;
      }
      if (recoveryTimer !== null) {
        clearInterval(recoveryTimer);
        recoveryTimer = null;
      }
      var el = statusEl();
      if (el) {
        el.dataset.active = "0";
        el.removeAttribute("hx-get");
        el.removeAttribute("hx-trigger");
        if (window.htmx) {
          window.htmx.process(el);
        }
      }
    }

    function clearDown() {
      downSince = null;
      if (downTimer !== null) {
        clearInterval(downTimer);
        downTimer = null;
      }
      if (recoveryTimer !== null) {
        clearInterval(recoveryTimer);
        recoveryTimer = null;
      }
    }

    function fetchHealthz() {
      return fetch(healthzUrl, { cache: "no-store", credentials: "same-origin" })
        .then(function (response) {
          if (response.status === 502 || response.status === 503 || response.status === 504) {
            return { down: true, ok: false, commit: "" };
          }
          if (!response.ok) {
            return { down: false, ok: false, commit: "" };
          }
          return response.json().then(
            function (data) {
              return {
                down: false,
                ok: data && data.status === "ok",
                commit: data && typeof data.commit === "string" ? data.commit.trim().toLowerCase() : "",
              };
            },
            function () {
              return { down: true, ok: false, commit: "" };
            }
          );
        })
        .catch(function () {
          return { down: true, ok: false, commit: "" };
        });
    }

    function triggerStatusRefresh() {
      if (terminalFailed || !window.htmx || !statusEl()) {
        return;
      }
      window.htmx.ajax("GET", statusUrl, { target: "#upgrade-status", swap: "outerHTML" });
    }

    function enterDown() {
      if (terminalFailed) {
        return;
      }
      if (downSince === null) {
        downSince = Date.now();
        setUiState("down", "down for 0s");
      }
      if (downTimer === null) {
        downTimer = setInterval(function () {
          if (downSince === null) {
            return;
          }
          var elapsed = Math.floor((Date.now() - downSince) / 1000);
          if (elapsed >= downThreshold) {
            terminalFailed = true;
            setUiState("failed", "failed — down for " + elapsed + "s (limit " + downThreshold + "s)");
            stopPolling();
            return;
          }
          setUiState("down", "down for " + elapsed + "s");
        }, 1000);
      }
      if (recoveryTimer === null) {
        recoveryTimer = setInterval(function () {
          if (terminalFailed) {
            return;
          }
          fetchHealthz().then(function (res) {
            if (!res.down && !terminalFailed) {
              setHealthzCommit(res.commit);
              triggerStatusRefresh();
            }
          });
        }, pollSeconds * 1000);
      }
    }

    function verifyWithHealthz() {
      var el = statusEl();
      if (!el || terminalFailed) {
        return;
      }
      // The server's state, not the host's: while a new request waits for the
      // host, status.json still says "ok" from the previous run.
      var state = el.dataset.state || "";
      var targetSha = (el.dataset.targetSha || "").trim().toLowerCase();
      var active = el.dataset.active === "1";

      if (active) {
        watched = true;
      }

      if (state === "ok" && watched) {
        fetchHealthz().then(function (res) {
          if (terminalFailed) {
            return;
          }
          if (res.down) {
            enterDown();
            return;
          }
          setHealthzCommit(res.commit);
          if (res.ok && (!targetSha || sameCommit(res.commit, targetSha))) {
            clearDown();
            setUiState("ok", res.commit ? "ok (" + res.commit.slice(0, 7) + ")" : "ok");
            stopPolling();
          } else {
            clearDown();
            setUiState("failed", res.commit ? "status ok, wrong sha (" + res.commit.slice(0, 7) + ")" : "status ok, wrong sha");
            stopPolling();
          }
        });
      } else if (active) {
        fetchHealthz().then(function (res) {
          if (terminalFailed) {
            return;
          }
          if (res.down) {
            enterDown();
          } else {
            setHealthzCommit(res.commit);
          }
        });
      }
    }

    function scrollLogToBottom() {
      var log = document.getElementById("upgrade-log");
      if (log) {
        log.scrollTop = log.scrollHeight;
      }
    }

    live.addEventListener("htmx:beforeSwap", function () {
      var log = document.getElementById("upgrade-log");
      if (log) {
        wasNearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 24;
      }
    });

    live.addEventListener("htmx:afterSwap", function () {
      if (terminalFailed) {
        stopPolling();
        return;
      }
      clearDown();
      if (wasNearBottom) {
        scrollLogToBottom();
      }
      verifyWithHealthz();
    });

    live.addEventListener("htmx:responseError", function (event) {
      var status = event.detail && event.detail.xhr ? event.detail.xhr.status : 0;
      if (status === 401 || status === 403) {
        location.reload();
        return;
      }
      if ((status === 502 || status === 503 || status === 504) && (isActive() || downSince !== null)) {
        enterDown();
        return;
      }
      // Keep polling rather than reload: a reload would hit the same error.
      if (!terminalFailed) {
        setUiState(statusEl() ? statusEl().dataset.state || "running" : "running", "status poll failed (HTTP " + status + ")");
      }
    });

    live.addEventListener("htmx:sendError", function () {
      if (!isActive() && downSince === null) {
        if (navigator.onLine) {
          location.reload();
        }
        return;
      }
      fetchHealthz().then(function (res) {
        if (!res.down && res.ok) {
          // Origin answers /healthz/ while the authenticated status poll failed:
          // likely a cross-origin CF Access login redirect.
          location.reload();
          return;
        }
        enterDown();
      });
    });

    scrollLogToBottom();
    verifyWithHealthz();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
