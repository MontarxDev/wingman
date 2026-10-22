const HELP = new Map();
let confirmPhrase = "";
let confirmResolve = null;
let knowledge = {};

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function showStatus(text, kind) {
  const node = document.getElementById("status");
  node.hidden = !text;
  node.textContent = text || "";
  node.className = "banner " + (kind || "ok");
}

async function api(url, body) {
  const response = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const payload = await response.json();
  if (response.status === 401) {
    showLogin();
    throw new Error(payload.error || "Sign in again.");
  }
  if (!payload.ok) throw new Error(payload.error || "That action did not complete.");
  return payload.result;
}

function call(command, args) {
  return api("/admin/api/call", { command: command, args: args || {} });
}

function attachHelp(node) {
  const row = HELP.get(node.getAttribute("data-help"));
  if (!row) return;
  const anchor = node.closest("label") || node;
  if (anchor.nextElementSibling && anchor.nextElementSibling.classList.contains("help")) return;
  const details = el("details", null, "help");
  details.appendChild(el("summary", "What this does and the trade-offs"));
  if (row.what) details.appendChild(el("p", row.what));
  if (row.recommended) details.appendChild(el("p", "Recommended for most.", "badge"));
  details.appendChild(el("h3", "Pros"));
  const pros = el("ul");
  row.pros.forEach(function (line) { pros.appendChild(el("li", line)); });
  details.appendChild(pros);
  details.appendChild(el("h3", "Cons"));
  const cons = el("ul");
  row.cons.forEach(function (line) { cons.appendChild(el("li", line)); });
  details.appendChild(cons);
  anchor.insertAdjacentElement("afterend", details);
}

function mountHelp() {
  document.querySelectorAll("[data-help]").forEach(attachHelp);
}

function askConfirm(phrase, text) {
  confirmPhrase = phrase;
  const dialog = document.getElementById("confirm");
  const input = document.getElementById("confirm-input");
  document.getElementById("confirm-title").textContent = "Type " + phrase + " to confirm";
  document.getElementById("confirm-text").textContent = text;
  input.value = "";
  document.getElementById("confirm-ok").disabled = true;
  dialog.showModal();
  input.focus();
  return new Promise(function (resolve) { confirmResolve = resolve; });
}

function finishConfirm(accepted) {
  const dialog = document.getElementById("confirm");
  if (dialog.open) dialog.close();
  const resolve = confirmResolve;
  confirmResolve = null;
  if (resolve) resolve(accepted);
}

async function confirmed(phrase, text, action) {
  const accepted = await askConfirm(phrase, text);
  if (!accepted) return null;
  const result = await action();
  showStatus("Done.", "ok");
  return result;
}

function bytes(value) {
  let number = Number(value) || 0;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  while (number >= 1024 && index < units.length - 1) {
    number /= 1024;
    index += 1;
  }
  return number.toFixed(index ? 1 : 0) + " " + units[index];
}

function eventTable(rows) {
  const table = el("table");
  const head = el("tr");
  ["When", "Action", "Person", "Result"].forEach(function (name) { head.appendChild(el("th", name)); });
  const thead = el("thead");
  thead.appendChild(head);
  table.appendChild(thead);
  const body = el("tbody");
  (rows || []).forEach(function (row) {
    const line = el("tr");
    line.appendChild(el("td", row.ts || ""));
    line.appendChild(el("td", row.event || ""));
    line.appendChild(el("td", row.actor || ""));
    line.appendChild(el("td", row.outcome || ""));
    body.appendChild(line);
  });
  if (!(rows || []).length) {
    const line = el("tr");
    const cell = el("td", "Nothing matched.");
    cell.colSpan = 4;
    line.appendChild(cell);
    body.appendChild(line);
  }
  table.appendChild(body);
  return table;
}

function pre(text) {
  const node = el("pre", text || "Nothing to show yet.");
  return node;
}

function showLogin() {
  document.getElementById("app").hidden = true;
  document.getElementById("login").hidden = false;
}

function showApp(upn) {
  document.getElementById("login").hidden = true;
  document.getElementById("app").hidden = false;
  document.getElementById("who").textContent = "Signed in as " + upn;
  const page = (location.hash || "#overview").replace("#", "") || "overview";
  showPage(document.getElementById("page-" + page) ? page : "overview");
}

function showPage(name) {
  document.querySelectorAll("[data-page-panel]").forEach(function (panel) {
    panel.hidden = panel.getAttribute("data-page-panel") !== name;
  });
  document.querySelectorAll("nav button").forEach(function (button) {
    if (button.getAttribute("data-page") === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  if (location.hash !== "#" + name) location.hash = "#" + name;
  const loaders = {
    overview: loadHealth,
    antivirus: loadAv,
    audit: loadAudit,
    access: loadAccess,
    models: loadModels,
    documents: loadDocs,
    updates: loadUpdates,
    backups: loadBackups,
    security: loadSecurity,
    alerts: loadAlerts,
    settings: loadSettings,
  };
  if (!loaders[name]) return;
  loaders[name]().catch(function (error) { showStatus(error.message, "bad"); });
}

function loadHealth() {
  return call("health").then(function (health) {
    const services = document.getElementById("services");
    clear(services);
    (health.services || []).forEach(function (row) {
      services.appendChild(el("span", row.name + " · " + row.state, "pill " + (row.state || "")));
    });
    const meters = document.getElementById("meters");
    clear(meters);
    const load = (health.cpu_load || []).map(function (item) { return Number(item).toFixed(2); }).join(", ");
    meters.appendChild(meter("Processor load", load || "Not available on this computer."));
    const memory = health.memory || {};
    const memoryText = memory.MemAvailable ? bytes(memory.MemAvailable) + " free of " + bytes(memory.MemTotal) : "Not available.";
    meters.appendChild(meter("Memory", memoryText));
    const disk = health.disk || {};
    meters.appendChild(meter("Disk", bytes(disk.used) + " used of " + bytes(disk.total)));
    const gpu = health.gpu || {};
    meters.appendChild(meter("Graphics card", gpu.available ? (gpu.text || "In use.") : (gpu.note || "No graphics card tool.")));
    const sig = health.signatures || {};
    meters.appendChild(meter("Virus signatures", (sig.level || "unknown") + (sig.age_hours == null ? "" : ", " + sig.age_hours + " hours old")));
    const alerts = document.getElementById("alerts");
    clear(alerts);
    const names = {
      "stale-signatures": "Virus signatures are getting old.",
      "signatures-critical": "Virus signatures are too old for new documents.",
      "service-down": "At least one service is not running.",
      disk: "The disk is more than 85 percent full.",
      "failed-logins": "Several sign-ins were refused.",
      "restore-failed": "The last backup restore test failed.",
      "backup-old": "The last backup is older than expected.",
      "audit-chain-break": "The audit log chain does not check out.",
      "trivy-critical": "A container scan reported a critical finding.",
      "new-advisory": "A new advisory is waiting on the Updates page.",
      luks: "The data disk is not reported as encrypted.",
    };
    if (!(health.alerts || []).length) alerts.appendChild(el("p", "No alerts right now.", "banner ok"));
    (health.alerts || []).forEach(function (item) {
      alerts.appendChild(el("p", names[item] || item, "banner warn"));
    });
  });
}

function meter(title, value) {
  const card = el("div", null, "card");
  card.appendChild(el("p", title, "stat"));
  card.appendChild(el("p", value));
  return card;
}

function loadAv() {
  return Promise.all([call("av.status"), call("av.quarantine"), call("av.history")]).then(function (parts) {
    const status = parts[0];
    const box = parts[1];
    const history = parts[2];
    const age = status.age_hours == null ? "the age is unknown" : status.age_hours + " hours old";
    document.getElementById("av-status").textContent = "Signatures are " + (status.level || "unknown") + " and " + age + ". Database: " + (status.database || "not installed") + ".";
    const list = document.getElementById("quarantine");
    clear(list);
    (box.files || []).forEach(function (file) {
      const row = el("div", null, "card");
      row.appendChild(el("p", file.name));
      row.appendChild(el("p", (file.reason || "Blocked") + (file.at ? " · " + file.at : ""), "note"));
      const actions = el("div", null, "actions");
      const restore = el("button", "Restore");
      restore.type = "button";
      restore.className = "secondary";
      restore.setAttribute("data-help", "av-restore");
      restore.addEventListener("click", function () {
        confirmed(file.name, "This moves the file back to the restored folder. Type the file name.", function () {
          return call("av.restore", { name: file.name, confirm: file.name }).then(loadAv);
        }).catch(function (error) { showStatus(error.message, "bad"); });
      });
      const remove = el("button", "Delete");
      remove.type = "button";
      remove.className = "danger";
      remove.setAttribute("data-help", "av-delete");
      remove.addEventListener("click", function () {
        confirmed(file.name, "This deletes the quarantined file. Type the file name.", function () {
          return call("av.delete", { name: file.name, confirm: file.name }).then(loadAv);
        }).catch(function (error) { showStatus(error.message, "bad"); });
      });
      actions.appendChild(restore);
      actions.appendChild(remove);
      row.appendChild(actions);
      attachHelp(restore);
      attachHelp(remove);
      list.appendChild(row);
    });
    if (!(box.files || []).length) list.appendChild(el("p", "Quarantine is empty.", "note"));
    const hist = document.getElementById("av-history");
    clear(hist);
    hist.appendChild(eventTable(history.events || []));
  });
}

function auditArgs() {
  return {
    user: document.getElementById("audit-user").value,
    action: document.getElementById("audit-action").value,
    document: document.getElementById("audit-document").value,
    start: document.getElementById("audit-start").value,
    end: document.getElementById("audit-end").value,
  };
}

function loadAudit() {
  return call("audit.search", auditArgs()).then(function (result) {
    const node = document.getElementById("audit-results");
    clear(node);
    node.appendChild(el("p", result.count + " events.", "note"));
    node.appendChild(eventTable(result.events || []));
  });
}

function renderKnowledge() {
  const node = document.getElementById("access-current");
  clear(node);
  const names = Object.keys(knowledge);
  if (!names.length) {
    node.appendChild(el("p", "No collection is mapped yet. People see nothing until you save a map.", "note"));
    return;
  }
  names.forEach(function (name) {
    const row = knowledge[name] || {};
    node.appendChild(el("p", name + " — allowed: " + ((row.allow_groups || []).join(", ") || "nobody") + "; blocked: " + ((row.deny_groups || []).join(", ") || "nobody")));
  });
}

function loadAccess() {
  return Promise.all([call("access.policy"), call("sessions.list")]).then(function (parts) {
    knowledge = (parts[0].policy && parts[0].policy.knowledge) || {};
    renderKnowledge();
    renderSessions(parts[1].sessions || []);
  });
}

function renderSessions(rows) {
  const node = document.getElementById("sessions");
  clear(node);
  node.appendChild(el("h3", "Active admin sessions"));
  if (!rows.length) node.appendChild(el("p", "No admin session is stored.", "note"));
  rows.forEach(function (row) {
    const card = el("div", null, "card");
    card.appendChild(el("p", (row.upn || "Unknown person") + (row.current ? " (this browser)" : "")));
    card.appendChild(el("p", "Until " + (row.expires || "unknown"), "note"));
    const button = el("button", "Revoke");
    button.type = "button";
    button.className = "danger";
    button.setAttribute("data-help", "session-revoke");
    button.addEventListener("click", function () {
      confirmed(row.id, "This signs that browser out. Type the session id shown next.", function () {
        return call("sessions.revoke", { id: row.id, confirm: row.id }).then(loadAccess);
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
    card.appendChild(el("p", row.id, "note"));
    card.appendChild(button);
    attachHelp(button);
    node.appendChild(card);
  });
}

function splitGroups(value) {
  return value.split(",").map(function (item) { return item.trim(); }).filter(Boolean);
}

function loadModels() {
  return Promise.all([call("models.status"), call("health")]).then(function (parts) {
    const status = parts[0];
    document.getElementById("engine-now").textContent = "Chat engine now: " + (status.engine || "ollama") + (status.model ? ". Selected model: " + status.model + "." : ".");
    document.querySelectorAll('input[name="engine"]').forEach(function (input) {
      input.checked = input.value === (status.engine || "ollama");
    });
    const select = document.getElementById("model-name");
    clear(select);
    (status.catalog || []).forEach(function (name) {
      const option = el("option", name);
      option.value = name;
      select.appendChild(option);
    });
    const gpu = (parts[1].gpu || {});
    const node = document.getElementById("gpu");
    clear(node);
    node.appendChild(el("p", gpu.available ? gpu.text : (gpu.note || "No graphics card numbers."), "note"));
  });
}

function loadDocs() {
  return call("docs.list").then(function (result) {
    const folders = document.getElementById("folders");
    clear(folders);
    const knowledge = result.knowledge || [];
    if (knowledge.length) {
      knowledge.forEach(function (row) {
        const card = el("div", null, "card");
        card.appendChild(el("p", row.name + " — " + row.indexed + " indexed"));
        folders.appendChild(card);
      });
      folders.appendChild(el("p", "Counts from " + (result.knowledge_source || "the index") + ".", "note"));
    }
    (result.folders || []).forEach(function (folder) {
      const card = el("div", null, "card");
      const indexed = folder.indexed || 0;
      card.appendChild(el("p", folder.name + " — " + folder.count + " files on disk, " + indexed + " indexed"));
      card.appendChild(el("p", (folder.files || []).join(", ") || "Empty folder.", "note"));
      folders.appendChild(card);
    });
    if (!(result.folders || []).length && !knowledge.length) folders.appendChild(el("p", "No drop folders yet.", "note"));
    const failures = document.getElementById("doc-failures");
    clear(failures);
    failures.appendChild(eventTable(result.failures || []));
  });
}

function loadUpdates() {
  return call("updates.status").then(function (result) {
    const node = document.getElementById("update-body");
    clear(node);
    node.appendChild(el("h3", "What an update would do"));
    node.appendChild(pre((result.plan || []).join("\n")));
    node.appendChild(el("h3", "Changelog and advisories"));
    node.appendChild(pre(result.briefing || "No changelog text."));
    const advisories = result.advisories || [];
    node.appendChild(el("p", advisories.length ? JSON.stringify(advisories) : "No new advisory is cached.", "note"));
    node.appendChild(el("h3", "Container scan"));
    const trivy = result.trivy;
    node.appendChild(pre(trivy && JSON.stringify(trivy).length > 2 ? JSON.stringify(trivy, null, 2) : "No Trivy report is stored yet. A missing report is not a pass."));
    node.appendChild(el("p", result.reboot_required ? "The operating system is waiting for a restart." : "No operating-system restart is waiting.", result.reboot_required ? "banner warn" : "banner ok"));
  });
}

function loadBackups() {
  return call("backups.status").then(function (result) {
    const node = document.getElementById("backup-body");
    clear(node);
    node.appendChild(el("p", "Schedule: " + (result.schedule || "not set")));
    node.appendChild(el("p", "Last success: " + (result.last_success || "none recorded")));
    const tests = result.restore_tests || [];
    node.appendChild(el("p", tests.length ? "Restore tests: " + JSON.stringify(tests) : "No restore test is recorded yet.", "note"));
  });
}

function loadSecurity() {
  return call("security.status").then(function (result) {
    const node = document.getElementById("security-body");
    clear(node);
    node.appendChild(el("h3", "Certificate"));
    node.appendChild(el("p", result.certificate || "No certificate date."));
    node.appendChild(el("h3", "Firewall bans"));
    node.appendChild(pre(result.fail2ban || "No ban list."));
    node.appendChild(el("h3", "Always-on outbound allowlist"));
    node.appendChild(pre(result.egress || "No allowlist file."));
    node.appendChild(el("h3", "Update-window allowlist"));
    node.appendChild(el("p", result.updates_open ? "The update window is open." : "The update window is closed. Registries are not in the standing allowlist.", "note"));
    node.appendChild(pre(result.egress_updates || ""));
    node.appendChild(el("h3", "CIS notes"));
    node.appendChild(pre(result.cis_script || ""));
    node.appendChild(el("h3", "OpenSCAP"));
    node.appendChild(pre(result.openscap || "No OpenSCAP report is on this server yet."));
  });
}

function selected(name) {
  const found = document.querySelector('input[name="' + name + '"]:checked');
  return found ? found.value : "";
}

function loadAlerts() {
  return call("alerts.get").then(function (result) {
    document.querySelectorAll('input[name="channel"]').forEach(function (input) {
      input.checked = input.value === (result.channel || "dashboard");
    });
    document.getElementById("smtp-host").value = result.smtp_host || "";
    document.getElementById("syslog-host").value = result.syslog_host || "";
  });
}

function loadSettings() {
  return call("settings.get").then(function (result) {
    document.querySelectorAll('input[name="chats"]').forEach(function (input) {
      input.checked = input.value === String(result.chat_retention_days || "365");
    });
    document.querySelectorAll('input[name="audit-years"]').forEach(function (input) {
      input.checked = input.value === String(result.audit_retention_years || "6");
    });
    document.getElementById("audit-years-custom").value = result.audit_retention_years || "6";
    document.querySelectorAll('input[name="content"]').forEach(function (input) {
      input.checked = input.value === (result.content_logging || "off");
    });
    const holds = document.getElementById("holds");
    clear(holds);
    const rows = result.holds || {};
    Object.keys(rows).forEach(function (name) {
      holds.appendChild(el("p", name + " — " + (rows[name].reason || "")));
    });
    if (!Object.keys(rows).length) holds.appendChild(el("p", "No legal hold is in place.", "note"));
  });
}

document.getElementById("confirm-input").addEventListener("input", function (event) {
  document.getElementById("confirm-ok").disabled = event.target.value !== confirmPhrase;
});
document.getElementById("confirm-ok").addEventListener("click", function () {
  if (document.getElementById("confirm-input").value === confirmPhrase) finishConfirm(true);
});
document.getElementById("confirm-cancel").addEventListener("click", function () { finishConfirm(false); });
document.getElementById("confirm").addEventListener("cancel", function (event) {
  event.preventDefault();
  finishConfirm(false);
});

document.getElementById("login-form").addEventListener("submit", function (event) {
  event.preventDefault();
  const error = document.getElementById("login-error");
  error.hidden = true;
  api("/admin/api/login", {
    upn: document.getElementById("upn").value,
    password: document.getElementById("password").value,
    totp: document.getElementById("totp").value,
  }).then(function (result) {
    document.getElementById("password").value = "";
    document.getElementById("totp").value = "";
    showApp(result.upn);
  }).catch(function (err) {
    error.hidden = false;
    error.textContent = err.message;
  });
});

document.getElementById("logout").addEventListener("click", function () {
  api("/admin/api/logout", {}).then(function () { showLogin(); }).catch(function () { showLogin(); });
});

document.querySelectorAll("nav button").forEach(function (button) {
  button.addEventListener("click", function () { showPage(button.getAttribute("data-page")); });
});
window.addEventListener("hashchange", function () {
  if (document.getElementById("app").hidden) return;
  const page = (location.hash || "#overview").replace("#", "");
  if (document.getElementById("page-" + page) && document.getElementById("page-" + page).hidden) showPage(page);
});

document.getElementById("refresh-health").addEventListener("click", function () {
  loadHealth().catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("av-update").addEventListener("click", function () {
  call("av.update").then(function (result) {
    showStatus(result.note || "Signatures were updated.", "ok");
    return loadAv();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("av-eicar").addEventListener("click", function () {
  call("av.eicar").then(function (result) {
    showStatus(result.message || "The test file was quarantined.", "ok");
    return loadAv();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("audit-search").addEventListener("click", function () {
  loadAudit().catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("audit-who").addEventListener("click", function () {
  call("audit.who", { document: document.getElementById("audit-document").value }).then(function (result) {
    const node = document.getElementById("audit-results");
    clear(node);
    node.appendChild(el("p", "Events that mention " + result.document, "note"));
    node.appendChild(eventTable(result.events || []));
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("audit-csv").addEventListener("click", function () {
  call("audit.csv", auditArgs()).then(function (result) {
    const blob = new Blob([result.csv || ""], { type: "text/csv" });
    const link = el("a", "audit.csv");
    link.href = URL.createObjectURL(blob);
    link.download = "localdesk-audit.csv";
    link.click();
    showStatus("Downloaded " + result.count + " rows.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("audit-verify").addEventListener("click", function () {
  call("audit.verify").then(function (result) {
    showStatus(result.ok ? "The audit chain checks out." : "The audit chain has a break.", result.ok ? "ok" : "bad");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("access-add").addEventListener("click", function () {
  const name = document.getElementById("collection").value.trim();
  if (!name) {
    showStatus("Name the collection first.", "bad");
    return;
  }
  knowledge[name] = {
    allow_groups: splitGroups(document.getElementById("allow-groups").value),
    deny_groups: splitGroups(document.getElementById("deny-groups").value),
  };
  renderKnowledge();
});
document.getElementById("access-save").addEventListener("click", function () {
  confirmed("SAVE", "This replaces the collection map. Type SAVE.", function () {
    return call("access.save", { knowledge: knowledge, confirm: "SAVE" }).then(loadAccess);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("access-check").addEventListener("click", function () {
  call("access.check", { upn: document.getElementById("check-upn").value }).then(function (result) {
    const node = document.getElementById("access-result");
    clear(node);
    node.appendChild(el("p", result.upn + " is in: " + ((result.groups || []).join(", ") || "no groups")));
    node.appendChild(el("p", "Can use: " + ((result.visible || []).join(", ") || "nothing")));
    node.appendChild(el("p", "Cannot use: " + ((result.hidden || []).join(", ") || "nothing else")));
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("access-sync").addEventListener("click", function () {
  call("access.sync").then(function (result) {
    const count = (result.offboarded || []).length;
    showStatus(result.note || (count + " people would be removed."), "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("access-disable").addEventListener("click", function () {
  const upn = document.getElementById("disable-upn").value.trim().toLowerCase();
  confirmed(upn, "This disables " + upn + " and plans the offboarding steps. Type their email.", function () {
    return call("access.disable", { upn: upn, confirm: upn });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("engine-set").addEventListener("click", function () {
  const engine = selected("engine");
  confirmed(engine, "Switching the engine restarts containers on the office server. Type " + engine + ".", function () {
    return call("engine.set", { engine: engine, confirm: engine });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("model-recommend").addEventListener("click", function () {
  call("models.recommend").then(function (result) {
    const node = document.getElementById("model-report");
    node.hidden = false;
    node.textContent = result.text || "";
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("model-test").addEventListener("click", function () {
  call("models.test").then(function (result) { showStatus(result.note || "Recorded.", "ok"); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("model-install").addEventListener("click", function () {
  const name = document.getElementById("model-name").value;
  confirmed(name, "This downloads " + name + " onto this server. Type the model name.", function () {
    return call("models.install", { name: name, confirm: name });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("model-remove").addEventListener("click", function () {
  const name = document.getElementById("model-name").value;
  confirmed(name, "This removes " + name + " from this server. Type the model name.", function () {
    return call("models.remove", { name: name, confirm: name });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("docs-reindex").addEventListener("click", function () {
  const path = document.getElementById("reindex-path").value.trim();
  confirmed(path, "The next pass will read this file again. Type the path.", function () {
    return call("docs.reindex", { path: path, confirm: path }).then(loadDocs);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("updates-apply").addEventListener("click", function () {
  confirmed("APPLY", "This backs up, applies the pinned update, and rolls back if health fails. Type APPLY.", function () {
    return call("updates.apply", { confirm: "APPLY" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("backups-run").addEventListener("click", function () {
  call("backups.run").then(function (result) {
    showStatus(result.note || "Backup finished.", "ok");
    return loadBackups();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("backups-restore").addEventListener("click", function () {
  const snapshot = document.getElementById("snapshot").value.trim();
  confirmed("RESTORE", "This restores snapshot " + snapshot + " over the data. Type RESTORE.", function () {
    return call("backups.restore", { snapshot: snapshot, confirm: "RESTORE" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("alerts-save").addEventListener("click", function () {
  confirmed("SAVE", "This changes where alerts are sent. Type SAVE.", function () {
    return call("alerts.save", {
      channel: selected("channel") || "dashboard",
      smtp_host: document.getElementById("smtp-host").value,
      syslog_host: document.getElementById("syslog-host").value,
      confirm: "SAVE",
    });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("alerts-test").addEventListener("click", function () {
  call("alerts.test").then(function (result) { showStatus(result.note || "Test sent.", "ok"); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("retention-save").addEventListener("click", function () {
  const custom = document.getElementById("audit-years-custom").value;
  const years = custom || selected("audit-years") || "6";
  confirmed("SAVE", "This changes how long chats and the audit log are kept. Type SAVE.", function () {
    return call("settings.save", {
      chat_retention_days: selected("chats") || "365",
      audit_retention_years: years,
      content_logging: selected("content") || "off",
      confirm: "SAVE",
    }).then(loadSettings);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("hold-place").addEventListener("click", function () {
  call("holds.place", {
    target: document.getElementById("hold-target").value,
    reason: document.getElementById("hold-reason").value,
  }).then(function () { return loadSettings(); }).then(function () { showStatus("Hold placed.", "ok"); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("hold-release").addEventListener("click", function () {
  const target = document.getElementById("hold-target").value.trim();
  confirmed(target, "Releasing a hold lets retention delete matching chats again. Type the name.", function () {
    return call("holds.release", {
      target: target,
      reason: document.getElementById("hold-reason").value,
      confirm: target,
    }).then(loadSettings);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("evidence-build").addEventListener("click", function () {
  call("evidence.build").then(function (result) {
    document.getElementById("evidence-result").textContent = "Pack: " + (result.path || "") + " — SHA-256 " + (result.sha256 || "");
    showStatus("Evidence pack is ready.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("logs-tail").addEventListener("click", function () {
  call("logs.tail", { service: document.getElementById("log-service").value }).then(function (result) {
    document.getElementById("log-text").textContent = result.text || "No lines.";
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

fetch("/admin/api/help").then(function (response) { return response.json(); }).then(function (payload) {
  (payload.result || []).forEach(function (row) { HELP.set(row.id, row); });
  mountHelp();
  return api("/admin/api/me");
}).then(function (me) {
  showApp(me.upn);
}).catch(function () {
  showLogin();
});
