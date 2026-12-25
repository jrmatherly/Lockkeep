/*
 * Console-wide vanilla JS. One file, no build step, no dependencies.
 * Every feature null-checks its elements so pages that lack them load clean.
 */
(function () {
  "use strict";

  // Spend-limits form: show only the field the selected scope needs.
  var scopeSelect = document.getElementById("scope_type");
  function toggleScopeFields() {
    if (!scopeSelect) return;
    var type = scopeSelect.value;
    document.getElementById("group-field").style.display =
      type === "rbac_group" ? "block" : "none";
    document.getElementById("user-field").style.display =
      type === "user" ? "block" : "none";
  }
  if (scopeSelect) {
    scopeSelect.addEventListener("change", toggleScopeFields);
    toggleScopeFields();
  }

  // Pasted keys: only the server knows whether it takes one, and only the browser knows whether the
  // page came over a safe connection. Without one, the reason takes the place of the key fields.
  if (!window.isSecureContext) {
    document.querySelectorAll("[data-secure-only]").forEach(function (el) {
      el.remove();
    });
    document.querySelectorAll("[data-insecure-only]").forEach(function (el) {
      el.hidden = false;
    });
  }

  // Setup: a part that belongs to one choice of a <select>. A hidden field isn't sent, so a key
  // that was typed before the choice changed stays in the browser.
  document.querySelectorAll("[data-show-when]").forEach(function (part) {
    var select = document.getElementById(part.dataset.showWhen);
    if (!select) return;
    var update = function () {
      part.hidden = select.value !== part.dataset.showValue;
      part.querySelectorAll("input, textarea").forEach(function (input) {
        input.disabled = part.hidden;
      });
    };
    select.addEventListener("change", update);
    window.addEventListener("pageshow", update);   // Back restores the choice without an event
    update();
  });

  // Setup: ask every 2 seconds whether the gateway has tried the answers, then show the result.
  var setupWait = document.querySelector("[data-setup-wait]");
  if (setupWait) {
    var silent = setupWait.querySelector("[data-setup-silent]");
    var offline = setupWait.querySelector("[data-setup-offline]");
    var silentSince = silent.hidden ? null : 0;
    var failures = 0;                             // in a row, and one says nothing
    var askSetup = function () {
      fetch("/setup/status").then(function (r) {
        if (r.redirected || r.status === 404) {   // locked, or finished in another window
          location.href = "/";
          return;
        }
        if (!r.ok) throw new Error(r.status);
        return r.json().then(function (now) {
          failures = 0;
          offline.hidden = true;
          if (now.state === "failed" || now.state === "active") {
            // Only a reload shows the new page when the address stays the same.
            if (location.pathname === "/setup/finish") location.reload();
            else location.href = "/setup/finish#gateway";
            return;
          }
          if (now.state !== "no_gateway") silentSince = null;
          else if (silentSince === null) silentSince = Date.now();
          silent.hidden = silentSince === null || Date.now() - silentSince < 60000;
          setTimeout(askSetup, 2000);
        });
      }).catch(function () {
        offline.hidden = ++failures < 5;
        setTimeout(askSetup, 2000);
      });
    };
    setTimeout(askSetup, 2000);
  }

  // The last line of the gateway's output says why it stopped.
  document.querySelectorAll("[data-scroll-end]").forEach(function (el) {
    el.scrollTop = el.scrollHeight;
  });

  // Edit-prefill: copy a configured cap into the create form. The gateway
  // upserts on create, so saving replaces the existing cap for that scope.
  // Unlimited caps prefill an empty amount; the field's `required` forces
  // the admin to type one (editing "unlimited" means giving it a number).
  var capForm = document.querySelector(
    'form[action="/spend/limits/create"]'
  );
  var capHeading = document.getElementById("cap-form-heading");
  document.querySelectorAll("[data-edit-cap]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      if (!capForm) return;
      capForm.scope_type.value = btn.dataset.scopeType;
      capForm.rbac_group_id.value = btn.dataset.rbacGroupId || "";
      capForm.user_id.value = btn.dataset.userId || "";
      capForm.amount_dollars.value = btn.dataset.amountDollars || "";
      capForm.period.value = btn.dataset.period;
      toggleScopeFields();
      if (capHeading) {
        capHeading.textContent =
          "Editing cap (saving replaces the existing cap)";
      }
      capForm.scrollIntoView({ behavior: "smooth", block: "center" });
      capForm.amount_dollars.focus();
    });
  });

  // Delete confirmation (spend-limits page). The scope label rides a data
  // attribute instead of an inline onsubmit: labels are admin-supplied
  // (user_id, GROUP_NAMES) and inline handlers entity-decode before the JS
  // parser runs, so a quote in a label would break -- or inject into --
  // the handler. dataset reads can't.
  document.querySelectorAll("form[data-confirm-scope]").forEach(
    function (form) {
      form.addEventListener("submit", function (ev) {
        var ok = window.confirm(
          "Delete the " + form.dataset.confirmScope + " cap? The " +
          "next cap that covers these people then applies, or none if there isn't one."
        );
        if (!ok) ev.preventDefault();
      });
    }
  );

  // Generic confirm for destructive/expensive POSTs (config publish / cancel /
  // rollback). Same dataset-not-inline rule as above.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (ev) {
      if (!window.confirm(form.dataset.confirm)) ev.preventDefault();
    });
  });

  // A slow form that costs something: a second click would send it again.
  document.querySelectorAll("form[data-submit-once]").forEach(function (form) {
    var button = form.querySelector("button[type=submit]");
    form.addEventListener("submit", function () { button.disabled = true; });
    // Back can restore the page with the button as it was.
    window.addEventListener("pageshow", function () { button.disabled = false; });
    // Esc stops the wait, and the page stays.
    window.addEventListener("keydown", function (ev) { if (ev.key === "Escape") button.disabled = false; });
  });

  // Copy-to-clipboard for GUIDs / model IDs (data-copy holds the value) or a
  // whole element's text (data-copy-target is a selector -- a 30 KB YAML does
  // not belong in an attribute). Hidden when the browser doesn't expose the
  // async clipboard (non-secure context, old engine).
  document.querySelectorAll("[data-copy], [data-copy-target]").forEach(function (btn) {
    if (!navigator.clipboard) {
      btn.style.display = "none";
      return;
    }
    btn.addEventListener("click", function () {
      var target = btn.dataset.copyTarget
        ? document.querySelector(btn.dataset.copyTarget)
        : null;
      if (btn.dataset.copyTarget && !target) return; // never copy "undefined"
      var text = target ? target.textContent : btn.dataset.copy;
      navigator.clipboard.writeText(text).then(function () {
        btn.classList.add("copy-btn--done");
        setTimeout(function () {
          btn.classList.remove("copy-btn--done");
        }, 1200);
      }).catch(function () {
        btn.title = "Copy failed";
      });
    });
  });

  // Client-side row filter -- wired on the audit page and on the Fleet lane's policy
  // card, whose keys span one table per category. A group header row is matched by its
  // rows, never by its own text: it shows while at least one of them does.
  var filter = document.querySelector("[data-table-filter]");
  if (filter) {
    var tables = document.querySelectorAll(filter.dataset.tableFilter);
    var applyFilter = function () {
      var needle = filter.value.toLowerCase();
      var total = 0;
      tables.forEach(function (table) {
        var header = null;
        var hits = 0;
        table.querySelectorAll("tbody tr").forEach(function (tr) {
          if (tr.classList.contains("data-table__group")) {
            header = tr;
            tr.style.display = "none";
            return;
          }
          var hit = tr.textContent.toLowerCase().indexOf(needle) !== -1;
          tr.style.display = hit ? "" : "none";
          if (hit) hits += 1;
          if (hit && header) header.style.display = "";
        });
        // A table in a collapsible section: hide the section with no match, and open
        // one the admin had collapsed when it holds a match.
        var section = table.closest("details");
        if (section) {
          section.style.display = hits ? "" : "none";
          if (needle && hits) section.open = true;
        }
        total += hits;
      });
      var empty = document.querySelector("[data-table-filter-empty]");
      if (empty) empty.hidden = total > 0;
    };
    filter.addEventListener("input", applyFilter);
    // Back restores the box's text without an input event.
    window.addEventListener("pageshow", function () {
      if (filter.value) applyFilter();
    });

    // A save in the table reloads the page. Carry the filter across that one reload
    // and no further: a filter restored on a later visit would hide rows unasked.
    var filterKey = "table-filter:" + location.pathname;
    tables.forEach(function (table) {
      table.addEventListener("submit", function (ev) {
        if (ev.defaultPrevented) return;
        try { sessionStorage.setItem(filterKey, filter.value); } catch (e) { /* blocked */ }
      });
    });
    var carried = null;
    try {
      carried = sessionStorage.getItem(filterKey);
      sessionStorage.removeItem(filterKey);
    } catch (e) { /* storage blocked: the filter just starts empty */ }
    if (carried) {
      filter.value = carried;
      applyFilter();
    }
  }
})();
