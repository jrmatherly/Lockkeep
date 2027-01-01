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

  // Managed policy: a template turns the switches of its form on or off, and a changed switch shows
  // the template that fits. The value of an option is the names of the switches that are on.
  var template = document.querySelector("[data-switch-template]");
  if (template) {
    var switches = Array.from(template.form.querySelectorAll("[data-template-switch]"));
    var showTemplate = function () {
      template.value = switches.filter(function (s) { return s.value === "on"; })
        .map(function (s) { return s.name; }).join(" ");
      if (template.selectedIndex === -1) template.value = "custom";
    };
    template.addEventListener("change", function () {
      var on = template.value.split(" ");
      switches.forEach(function (s) { s.value = on.includes(s.name) ? "on" : "off"; });
    });
    switches.forEach(function (s) { s.addEventListener("change", showTemplate); });
    window.addEventListener("pageshow", showTemplate);   // Back restores the switches without an event
    showTemplate();
    template.closest(".form-field").hidden = false;
  }

  // Setup: ask every 2 seconds whether the gateway has tried the answers, then show the result.
  // With a state in data-setup-wait, wait until every replica runs the active version, or until
  // the state changes.
  var setupWait = document.querySelector("[data-setup-wait]");
  if (setupWait) {
    var silent = setupWait.querySelector("[data-setup-silent]");
    var offline = setupWait.querySelector("[data-setup-offline]");
    var shown = setupWait.getAttribute("data-setup-wait");
    var silentSince = !silent || silent.hidden ? null : 0;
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
          if (shown ? now.is_settled || now.state !== shown
                    : now.state === "failed" || now.state === "active") {
            // Only a reload shows the new page when the address stays the same.
            if (location.pathname === "/setup/finish") location.reload();
            else location.href = "/setup/finish#gateway";
            return;
          }
          if (now.state !== "no_gateway") silentSince = null;
          else if (silentSince === null) silentSince = Date.now();
          if (silent) silent.hidden = silentSince === null || Date.now() - silentSince < 60000;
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

  // Ask before a form is sent. The dialog's button repeats the label of the button that was
  // pressed. A deletion starts on Cancel, so that Enter doesn't delete.
  function ask(title, text, pressed, send) {
    var danger = pressed.classList.contains("btn--danger");
    var dialog = document.createElement("dialog");
    dialog.className = "dialog";
    dialog.setAttribute("aria-labelledby", "dialog-title");
    dialog.setAttribute("aria-describedby", "dialog-text");
    dialog.innerHTML = '<form method="dialog"><h2 id="dialog-title"></h2>' +
      '<p id="dialog-text"></p><div class="dialog__actions">' +
      '<button class="btn" value="">Cancel</button>' +
      '<button class="btn" value="yes"></button></div></form>';
    // Only as text: names in it come from people.
    dialog.querySelector("h2").textContent = title;
    dialog.querySelector("p").textContent = text;
    dialog.querySelector("p").hidden = !text;
    var buttons = dialog.querySelectorAll("button");
    buttons[1].textContent = pressed.textContent.trim();
    buttons[1].classList.add(danger ? "btn--danger" : "btn--primary");
    buttons[danger ? 0 : 1].autofocus = true;
    // The Enter that opened the dialog, still held down, must not answer it.
    dialog.addEventListener("keydown", function (ev) {
      if (ev.repeat && ev.key === "Enter") ev.preventDefault();
    });
    // Nor may the second click of a double click.
    dialog.addEventListener("click", function (ev) {
      if (ev.detail > 1) ev.preventDefault();
    });
    dialog.addEventListener("close", function () {
      dialog.remove();
      if (dialog.returnValue === "yes") send();
    });
    document.body.appendChild(dialog);
    dialog.showModal();
  }

  function askFirst(form, title, text) {
    var agreed = false;
    form.addEventListener("submit", function (ev) {
      if (agreed) {
        agreed = false;
        return;
      }
      ev.preventDefault();
      var pressed = ev.submitter || form.querySelector("button[type=submit]");
      ask(title, text, pressed, function () {
        agreed = true;
        form.requestSubmit(pressed);
      });
    });
  }

  // The scope label rides a data attribute instead of an inline onsubmit: labels are
  // admin-supplied (user_id, GROUP_NAMES) and inline handlers entity-decode before the JS
  // parser runs, so a quote in a label would break -- or inject into -- the handler.
  document.querySelectorAll("form[data-confirm-scope]").forEach(function (form) {
    var pool = form.dataset.confirmPool;
    askFirst(form, "Delete the " + form.dataset.confirmScope + " cap?", "The next cap that " +
      "covers these people then applies, or none if there isn't one." +
      (pool ? " The group's shared budget (" + pool + ") is deleted too." : ""));
  });

  // The first question of the text is the title.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    var parts = form.dataset.confirm.match(/^([^?]*\?)?\s*([^]*)$/);
    askFirst(form, parts[1] || "Are you sure?", parts[2]);
  });

  // A long text would be lost if the sign-in, here or in front of the console, had ended: the
  // browser would open a sign-in page instead. So ask for this page first, and keep the text.
  document.querySelectorAll('form[method="post"]').forEach(function (form) {
    if (!form.querySelector("textarea")) return;
    var note = null;
    var waiting = false;
    form.addEventListener("submit", function (ev) {
      if (ev.defaultPrevented) return;            // the question comes first
      ev.preventDefault();
      if (waiting) return;                        // the second click of a double click
      waiting = true;
      fetch(location.pathname + location.search,
        { redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(10000) })
        .then(function (r) {
          if (r.type === "opaqueredirect" || r.status === 401 || r.status === 403) return "ended";
          return r.ok ? "" : "the console answered with an error (" + r.status + ")";
        }, function () { return ""; })            // no answer: the browser says so itself
        .then(function (problem) {
          waiting = false;
          if (note) note.remove();
          if (!problem) return form.submit();     // no event, so nothing asks again
          note = document.createElement("div");
          note.className = "alert alert--error";
          note.setAttribute("role", "alert");
          var setup = location.pathname.startsWith("/setup/");      // a code opens it, no sign-in
          var link = ' <a href="' + (setup ? "/setup" : "/") + '" target="_blank" rel="noopener">' +
            (setup ? "Unlock it" : "Sign in") + " in a new tab</a>, then come back and send it again.";
          if (problem === "ended") {
            problem = setup ? "the setup is locked again" : "your sign-in has ended";
          } else {
            link = " Try again in a moment.";
          }
          note.innerHTML = "Nothing was sent, because " + problem + ". Your text is still here." + link;
          form.appendChild(note);
        });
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
