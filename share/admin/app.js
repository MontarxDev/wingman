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
  const body = Object.assign({}, args || {});
  const inline = document.getElementById("confirm-totp");
  const code = document.getElementById("reauth-code");
  const value = (inline && inline.value.trim()) || (code && code.value.trim()) || "";
  if (value && !body.totp) body.totp = value;
  return api("/admin/api/call", { command: command, args: body });
}

function fillHelp(id) {
  const row = HELP.get(id);
  const panel = document.getElementById("help-panel");
  const body = document.getElementById("help-body");
  const title = document.getElementById("help-title");
  if (!row || !panel || !body || !title) return;
  title.textContent = row.title || "This setting";
  clear(body);
  if (row.what) body.appendChild(el("p", row.what));
  if (row.recommended) body.appendChild(el("p", "Recommended for most.", "badge"));
  if (row.pros && row.pros.length) {
    body.appendChild(el("h3", "Pros"));
    const pros = el("ul");
    row.pros.forEach(function (line) { pros.appendChild(el("li", line)); });
    body.appendChild(pros);
  }
  if (row.cons && row.cons.length) {
    body.appendChild(el("h3", "Cons"));
    const cons = el("ul");
    row.cons.forEach(function (line) { cons.appendChild(el("li", line)); });
    body.appendChild(cons);
  }
  panel.hidden = false;
}

function attachHelp(node) {
  if (!node || node.dataset.helpBound) return;
  node.dataset.helpBound = "1";
  function show() { fillHelp(node.getAttribute("data-help")); }
  node.addEventListener("focus", show);
  node.addEventListener("click", show);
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
  const totp = document.getElementById("confirm-totp");
  if (totp) totp.value = "";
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

function failedResult(result) {
  if (!result || typeof result !== "object") return "";
  const inner = result.result && typeof result.result === "object" ? result.result : result;
  const outcome = typeof inner.result === "string" ? inner.result : "";
  if (outcome === "rolled-back" || inner.state === "rolled-back") {
    return inner.note || inner.error || "The change was rolled back.";
  }
  if (outcome === "backup-failed" || inner.state === "backup-failed") {
    return inner.note || inner.error || "The backup failed, so nothing was changed.";
  }
  if (inner.ok === false || inner.ran === false || inner.error) {
    return inner.note || inner.error || inner.message || "That did not finish.";
  }
  return "";
}

function jobIdOf(row) {
  if (!row || typeof row !== "object") return "";
  if (row.job_id) return row.job_id;
  if (row.command && row.id && (row.state === "running" || row.state === "done" || row.state === "error")) return row.id;
  return "";
}

function settle(result) {
  let current = result;
  let waits = 0;
  function step() {
    const id = jobIdOf(current);
    if (!current || !id || current.state !== "running" || waits >= 450) {
      if (current && current.state === "running") {
        return Promise.resolve({ ok: false, error: "That is still running. Check again in a minute." });
      }
      if (current && current.state === "done") {
        return Promise.resolve(current.result && typeof current.result === "object" ? current.result : current);
      }
      if (current && current.state === "error") {
        return Promise.resolve({ ok: false, error: current.error || "That did not finish." });
      }
      return Promise.resolve(current);
    }
    waits += 1;
    const phase = current && current.phase;
    const phases = {
      queued: "Queued.",
      downloading: "Downloading.",
      starting: "Starting the document reader.",
      waiting: "Waiting until document reading is ready.",
      on: "On.",
    };
    showStatus(phases[phase] || "Working on the server.", "ok");
    return new Promise(function (resolve) { setTimeout(resolve, 2000); }).then(function () {
      return call("jobs.get", { id: id });
    }).then(function (next) {
      current = next;
      return step();
    });
  }
  return step();
}

async function confirmed(phrase, text, action) {
  const accepted = await askConfirm(phrase, text);
  if (!accepted) return null;
  const result = await settle(await action());
  const problem = failedResult(result);
  showStatus(problem || "Done.", problem ? "bad" : "ok");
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

function roleNames(groups) {
  const names = (groups || []).slice();
  const alias = {
    "LocalDesk-Admins": "Wingman-Admins",
    "LocalDesk-Auditors": "Wingman-Auditors",
    "LocalDesk-Helpdesk": "Wingman-Helpdesk",
    "LocalDesk-SkillApprovers": "Wingman-SkillApprovers",
    "LocalDesk-Users": "Wingman-Users"
  };
  names.forEach(function (name) {
    if (alias[name] && names.indexOf(alias[name]) === -1) names.push(alias[name]);
  });
  return names;
}

function showApp(upn, groups) {
  document.getElementById("login").hidden = true;
  document.getElementById("app").hidden = false;
  document.getElementById("who").textContent = "Signed in as " + upn;
  const names = roleNames(groups);
  window.wingmanGroups = names;
  const approverOnly = names.indexOf("Wingman-SkillApprovers") !== -1 && names.indexOf("Wingman-Admins") === -1 && names.indexOf("Wingman-Auditors") === -1 && names.indexOf("Wingman-Helpdesk") === -1;
  const requested = (location.hash || "#overview").replace("#", "") || "overview";
  const page = approverOnly ? "skills" : requested;
  showPage(document.getElementById("page-" + page) ? page : "overview");
}

function setPageState(text, kind) {
  const node = document.getElementById("page-state");
  if (!node) return;
  node.hidden = !text;
  node.textContent = text || "";
  node.className = "page-state" + (kind ? " " + kind : "");
}

const PAGE_COPY = {
  overview: ["Overview", "Whether the server is up, and what needs a person."],
  alerts: ["Alerts", "Where this server sends a virus hit, a full disk, or a failed backup."],
  access: ["People and sessions", "Who can see which documents, and who is signed in."],
  sources: ["Knowledge sources", "Folders this server is allowed to read. It does not change the original."],
  documents: ["Documents", "What has been indexed, per group."],
  models: ["Models and engine", "The model everyone uses lives on this server. A change waits for replies already in progress."],
  skills: ["Skills", "A skill is scanned before anyone else can use it."],
  connections: ["Connections", "Accounts that stay on this server's network."],
  copilot: ["Office and meetings", "Drafts and notes for the groups you name."],
  audit: ["Audit log", "Who did what. The chain is checked on this server."],
  settings: ["Retention and memory", "How long chats stay, and whether personal notes are allowed."],
  compliance: ["Compliance evidence", "A zip of the policies that are actually on this server."],
  updates: ["Updates and components", "Every bundled part, its version, and a sealed snapshot before a change."],
  backups: ["Backups", "An encrypted copy you can restore."],
  security: ["Security", "Certificate, firewall, and the last scan."],
  antivirus: ["Antivirus", "ClamAV signatures and the quarantine."],
  logs: ["Logs", "The latest lines from one service. Follow keeps reading."],
  branding: ["Branding", "The institution name on Wingman's own pages."],
  features: ["Features", "Turn OCR, Docling V2, transcription, search, workflows, and Microsoft 365 on or off."],
  network: ["Network", "Air-gapped, online, or a timed window. Each change asks for a word and a code."]
};

function showPage(name) {
  document.querySelectorAll("[data-page-panel]").forEach(function (panel) {
    panel.hidden = panel.getAttribute("data-page-panel") !== name;
  });
  const copy = PAGE_COPY[name];
  if (copy) {
    document.getElementById("app-title").textContent = copy[0];
    const lede = document.querySelector(".topbar .lede");
    if (lede) lede.textContent = copy[1];
  }
  document.querySelectorAll("nav button").forEach(function (button) {
    if (button.getAttribute("data-page") === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  if (location.hash !== "#" + name) location.hash = "#" + name;
  paintNetworkFromServer();
  const loaders = {
    overview: loadHealth,
    antivirus: loadAv,
    audit: loadAudit,
    access: loadAccess,
    models: loadModels,
    sources: loadSources,
    documents: loadDocs,
    updates: loadUpdates,
    backups: loadBackups,
    security: loadSecurity,
    alerts: loadAlerts,
    settings: loadSettings,
    skills: loadSkills,
    connections: loadConnections,
    copilot: loadCopilot,
    branding: loadBranding,
    features: loadFeatures,
    network: loadNetwork,
  };
  const title = name.charAt(0).toUpperCase() + name.slice(1);
  setPageState("Loading " + title + "…", "loading");
  const run = loaders[name];
  if (!run) {
    setPageState("");
    return;
  }
  run().then(function () { setPageState(""); }).catch(function (error) {
    setPageState(error.message || "This page could not load.", "error");
    showStatus(error.message, "bad");
  });
}

function loadHealth() {
  return call("health").then(function (health) {
    const services = document.getElementById("services");
    clear(services);
    (health.services || []).forEach(function (row) {
      services.appendChild(el("span", row.name + " · " + row.state, "pill " + (row.state || "")));
    });
    document.getElementById("code-runner-health").textContent = health.code_runner || "";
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
    const network = health.network || {};
    const catalog = health.catalog || {};
    const networkNode = document.getElementById("network-health");
    if (networkNode) {
      clear(networkNode);
      const last = network.last_switch || {};
      const modeLabel = network.mode === "airgap" ? "Air-gapped" : network.mode === "online" ? "Online" : network.mode === "window" ? "Online window" : "";
      if (!network.mode) {
        networkNode.appendChild(el("p", "Network mode unknown, check the server", "note warn"));
      } else {
        networkNode.appendChild(el("p", "Network mode: " + modeLabel + ".", "note"));
      }
      networkNode.appendChild(el("p", last.at ? "Last switch " + last.at + " by " + (last.actor || "unknown") + ". " + (last.reason || "") : "No network switch is recorded.", "note"));
      const catalogLine = network.mode === "airgap"
        ? "Catalog refresh is off while air-gapped (revision " + (catalog.revision || 1) + ")."
        : (catalog.banner || "Catalog revision 1, not refreshed yet.");
      networkNode.appendChild(el("p", catalogLine, "note"));
      const age = catalog.age_days;
      networkNode.appendChild(el("p", age == null ? "Catalog age: not refreshed yet." : "Catalog age: " + age + " day(s).", "note"));
      networkNode.appendChild(el("p", "Blocked outbound attempts: " + ((health.blocked_outbound || []).length) + ".", "note"));
    }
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
  }).catch(function (error) {
    const networkNode = document.getElementById("network-health");
    if (networkNode) {
      clear(networkNode);
      networkNode.appendChild(el("p", "Network mode unknown, check the server", "note warn"));
    }
    paintNetwork(null);
    throw error;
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

function chatReason() {
  return document.getElementById("chat-reason").value.trim();
}

function loadAccess() {
  return Promise.all([
    call("access.policy"),
    call("sessions.list"),
    call("chat.sessions"),
    call("chat.settings"),
  ]).then(function (parts) {
    knowledge = (parts[0].policy && parts[0].policy.knowledge) || {};
    renderKnowledge();
    renderSessions(parts[1].sessions || []);
    renderChatSessions(parts[2].users || []);
    applyChatSettings(parts[3] || {});
  });
}

function applyChatSettings(settings) {
  const values = {
    "session-hours": String(settings.session_hours || "8"),
    "idle-minutes": String(settings.idle_minutes || "60"),
    "grace-minutes": String(settings.grace_minutes || "15"),
  };
  Object.keys(values).forEach(function (name) {
    document.querySelectorAll('input[name="' + name + '"]').forEach(function (input) {
      input.checked = input.value === values[name];
    });
  });
}

function renderChatSessions(users) {
  const node = document.getElementById("chat-sessions");
  clear(node);
  if (!users.length) {
    node.appendChild(el("p", "No chat session is active.", "note"));
    return;
  }
  users.forEach(function (user) {
    const card = el("div", null, "card");
    card.appendChild(el("p", user.email + (user.disabled ? " (sign-in disabled)" : "")));
    const sessions = user.sessions || [];
    if (!sessions.length) card.appendChild(el("p", "No active session.", "note"));
    sessions.forEach(function (row) {
      card.appendChild(el("p", (row.device || "Unknown device") + "  " + (row.ip || "unknown") + "  last seen " + (row.last_seen || "unknown"), "note"));
    });
    const signout = el("button", "Sign out now");
    signout.type = "button";
    signout.className = "danger";
    signout.setAttribute("data-help", "chat-signout");
    signout.addEventListener("click", function () {
      const reason = chatReason();
      if (reason.length < 3) {
        showStatus("Give a reason before doing this.", "bad");
        return;
      }
      call("chat.revoke", { email: user.email, reason: reason }).then(function () {
        showStatus("Signed out " + user.email + ".", "ok");
        return loadAccess();
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
    const toggle = el("button", user.disabled ? "Enable user" : "Disable user");
    toggle.type = "button";
    toggle.className = user.disabled ? "secondary" : "danger";
    toggle.setAttribute("data-help", user.disabled ? "chat-enable" : "chat-disable");
    toggle.addEventListener("click", function () {
      const reason = chatReason();
      if (reason.length < 3) {
        showStatus("Give a reason before doing this.", "bad");
        return;
      }
      if (user.disabled) {
        call("chat.enable", { email: user.email, reason: reason }).then(loadAccess).catch(function (error) { showStatus(error.message, "bad"); });
        return;
      }
      confirmed(user.email, "This blocks sign-in for " + user.email + " until you enable them. Type their email.", function () {
        return call("chat.disable", { email: user.email, confirm: user.email, reason: reason }).then(loadAccess);
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
    card.appendChild(signout);
    card.appendChild(toggle);
    attachHelp(signout);
    attachHelp(toggle);
    node.appendChild(card);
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
    card.appendChild(el("p", "Handle " + row.id, "note"));
    card.appendChild(button);
    attachHelp(button);
    node.appendChild(card);
  });
}

function splitGroups(value) {
  return value.split(",").map(function (item) { return item.trim(); }).filter(Boolean);
}

function libraryFilters() {
  const fit = document.getElementById("library-fit").value;
  return {
    origin: document.getElementById("library-origin").value,
    country: document.getElementById("library-country").value.trim(),
    company: document.getElementById("library-company").value.trim(),
    role: document.getElementById("library-role").value,
    fit: fit === "" ? "" : Number(fit),
    engine: document.getElementById("library-engine").value,
    quant: document.getElementById("library-quant").value,
    licence: document.getElementById("library-licence").value.trim(),
    min_context: Number(document.getElementById("library-context").value || 0)
  };
}

function loadLibrary() {
  return call("models.library", libraryFilters()).then(renderLibrary);
}

function loadModels() {
  return Promise.all([call("models.status"), call("health"), loadLibrary()]).then(function (parts) {
    const status = parts[0];
    const swap = status.swap || {};
    document.getElementById("engine-now").textContent = "Chat engine now: " + (status.engine || "ollama") + (status.model ? ". Selected model: " + status.model + "." : ".") + (status.quant ? " vLLM quant: " + status.quant + "." : "") + (status.us_only ? " US-only is on." : " US-only is off.");
    const revision = document.getElementById("catalog-revision");
    if (revision) revision.textContent = status.catalog_banner || "Catalog revision 1, not refreshed yet.";
    const pending = document.getElementById("catalog-pending");
    if (pending) {
      clear(pending);
      (status.pending || []).forEach(function (name) {
        const row = el("p", name + " is waiting for approval. ", "note");
        const button = el("button", "Approve");
        button.type = "button";
        button.addEventListener("click", function () {
          const reason = (document.getElementById("update-reason").value || "").trim();
          confirmed("APPROVE", "Approving " + name + " makes it selectable. Type APPROVE.", function () {
            return call("catalog.approve", { model: name, reason: reason });
          }).then(loadModels);
        });
        row.appendChild(button);
        pending.appendChild(row);
      });
    }
    renderRoles(status);
    const groupNote = document.getElementById("model-default-group");
    const accessNote = document.getElementById("default-group-note");
    const groupLine = status.default_group
      ? "New people are placed in " + status.default_group + ", which can use the default chat model. Remove them from that group, or take the group off the model, to restrict them."
      : "No group can use the chat model, so new people see no models until you allow a group.";
    if (groupNote) groupNote.textContent = groupLine;
    if (accessNote) accessNote.textContent = groupLine;
    const swapNode = document.getElementById("swap-state");
    if (swapNode) {
      swapNode.textContent = swap.phase === "draining"
        ? "A model change is finishing " + (swap.inflight || 0) + " reply(ies) on " + (swap.active_model || "the previous model") + ". New messages wait, then use " + (swap.pending_model || "the new model") + "."
        : "No model change is in progress.";
    }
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

function sourceKind() {
  return document.getElementById("source-type").value;
}

function showSourceFields() {
  const kind = sourceKind();
  const visible = {
    "source-local-fields": kind === "local",
    "source-host-fields": kind === "smb" || kind === "nfs",
    "source-share-fields": kind === "smb",
    "source-export-fields": kind === "nfs",
    "source-url-fields": kind === "webdav",
    "source-site-fields": kind === "sharepoint",
    "source-user-fields": kind === "onedrive",
    "source-bucket-fields": kind === "s3",
    "source-folder-fields": kind === "gdrive",
    "source-login-fields": kind === "smb" || kind === "webdav",
    "source-graph-fields": kind === "sharepoint" || kind === "onedrive",
    "source-s3-secret-fields": kind === "s3",
    "source-gdrive-secret-fields": kind === "gdrive",
  };
  Object.keys(visible).forEach(function (id) {
    const node = document.getElementById(id);
    if (node) node.hidden = !visible[id];
  });
}

function sourcePayload() {
  const kind = sourceKind();
  const secrets = {};
  if (kind === "smb" || kind === "webdav") {
    secrets.username = document.getElementById("source-username").value;
    secrets.password = document.getElementById("source-password").value;
    if (kind === "smb") secrets.domain = document.getElementById("source-domain").value;
  }
  if (kind === "sharepoint" || kind === "onedrive") {
    secrets.tenant_id = document.getElementById("source-tenant").value;
    secrets.client_id = document.getElementById("source-client").value;
    secrets.client_secret = document.getElementById("source-client-secret").value;
  }
  if (kind === "s3") {
    secrets.access_key_id = document.getElementById("source-access-key").value;
    secrets.secret_access_key = document.getElementById("source-secret-key").value;
  }
  if (kind === "gdrive") {
    secrets.client_email = document.getElementById("source-client-email").value;
    secrets.private_key = document.getElementById("source-private-key").value;
  }
  const payload = {
    id: document.getElementById("source-id").value,
    name: document.getElementById("source-name").value.trim(),
    type: kind,
    interval_minutes: Number(document.getElementById("source-interval").value),
    include: document.getElementById("source-include").value,
    exclude: document.getElementById("source-exclude").value,
    file_types: document.getElementById("source-file-types").value,
    groups: document.getElementById("source-groups").value,
    path: document.getElementById("source-path").value.trim(),
    host: document.getElementById("source-host").value.trim(),
    share: document.getElementById("source-share").value.trim(),
    export: document.getElementById("source-export").value.trim(),
    url: document.getElementById("source-url").value.trim(),
    site: document.getElementById("source-site").value.trim(),
    library: document.getElementById("source-library").value.trim(),
    user: document.getElementById("source-user").value.trim(),
    endpoint: document.getElementById("source-endpoint").value.trim(),
    bucket: document.getElementById("source-bucket").value.trim(),
    prefix: document.getElementById("source-prefix").value.trim(),
    region: document.getElementById("source-region").value.trim(),
    folder_id: document.getElementById("source-folder").value.trim(),
    read_only: true,
  };
  const filled = {};
  Object.keys(secrets).forEach(function (key) {
    if (secrets[key]) filled[key] = secrets[key];
  });
  if (Object.keys(filled).length) payload.secrets = filled;
  return payload;
}

function fillSource(row) {
  document.getElementById("source-id").value = row.id || "";
  document.getElementById("source-name").value = row.name || "";
  document.getElementById("source-type").value = row.type || "local";
  document.getElementById("source-interval").value = String(row.interval_minutes == null ? 60 : row.interval_minutes);
  const location = row.location || {};
  document.getElementById("source-path").value = location.path || "";
  document.getElementById("source-host").value = location.host || "";
  document.getElementById("source-share").value = location.share || "";
  document.getElementById("source-export").value = location.export || "";
  document.getElementById("source-url").value = location.url || "";
  document.getElementById("source-site").value = location.site || "";
  document.getElementById("source-library").value = location.library || "Documents";
  document.getElementById("source-user").value = location.user || "";
  document.getElementById("source-endpoint").value = location.endpoint || "";
  document.getElementById("source-bucket").value = location.bucket || "";
  document.getElementById("source-prefix").value = location.prefix || "";
  document.getElementById("source-region").value = location.region || "us-east-1";
  document.getElementById("source-folder").value = location.folder_id || "";
  document.getElementById("source-include").value = (row.include || []).join(", ");
  document.getElementById("source-exclude").value = (row.exclude || []).join(", ");
  document.getElementById("source-file-types").value = (row.file_types || []).join(", ");
  document.getElementById("source-groups").value = (row.groups || []).join(", ");
  document.getElementById("source-password").value = "";
  document.getElementById("source-client-secret").value = "";
  document.getElementById("source-secret-key").value = "";
  document.getElementById("source-private-key").value = "";
  showSourceFields();
}

function badge(text, kind) {
  return el("span", text, "badge " + (kind || ""));
}

function loadSources() {
  showSourceFields();
  return call("sources.list").then(function (result) {
    const list = document.getElementById("sources-list");
    clear(list);
    const rows = result.sources || [];
    if (!rows.length) {
      list.appendChild(el("p", "No knowledge sources yet. Add a folder or a share below.", "note"));
      return;
    }
    rows.forEach(function (row) {
      const card = el("div", null, "card");
      const status = row.status || {};
      card.appendChild(el("p", row.name + " · " + row.type));
      const flags = el("p");
      flags.appendChild(badge(row.paused ? "Paused" : "Active", row.paused ? "warn" : "ok"));
      flags.appendChild(badge("Read only", "ok"));
      const count = status.files || 0;
      flags.appendChild(badge(count + (count === 1 ? " file" : " files"), ""));
      card.appendChild(flags);
      const when = status.last_sync ? "Last sync " + status.last_sync : "Not synced yet";
      const errors = (status.errors || []).length ? " Errors: " + status.errors.join("; ") : "";
      card.appendChild(el("p", when + "." + errors, errors ? "banner warn" : "note"));
      card.appendChild(el("p", "Groups: " + ((row.groups || []).join(", ") || "none"), "note"));
      const edit = el("button", "Edit");
      edit.type = "button";
      edit.className = "secondary";
      edit.addEventListener("click", function () { fillSource(row); });
      card.appendChild(edit);
      list.appendChild(card);
    });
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

function safeLink(href, label) {
  if (!/^https:\/\//.test(href || "")) return el("span", label);
  const link = document.createElement("a");
  link.textContent = label;
  link.href = href;
  link.rel = "noopener noreferrer";
  link.target = "_blank";
  return link;
}

function componentGroups(rows) {
  const groups = [
    ["Programs", ["image", "package", "bundled", "signatures"]],
    ["Models", ["model"]],
    ["Connectors", ["connector"]],
    ["Libraries", ["library"]],
  ];
  return groups.map(function (group) {
    return { title: group[0], rows: rows.filter(function (row) { return group[1].indexOf(row.kind) !== -1; }) };
  }).filter(function (group) { return group.rows.length; });
}

function componentCard(row) {
  const card = el("div", null, "card");
  card.setAttribute("data-component", row.id);
  card.appendChild(el("p", row.name));
  card.appendChild(el("p", "Installed " + (row.installed || "unknown") + ". Latest " + (row.latest || row.installed || "unknown") + ". " + (row.status || ""), "note"));
  if (row.auto) card.appendChild(el("p", "This is the only automatic update.", "note"));
  if (row.note) card.appendChild(el("p", row.note, "note"));
  if (row.known && row.known.length) card.appendChild(el("p", "Earlier versions: " + row.known.join(", "), "note"));
  const links = el("p");
  if (row.changelog) {
    links.appendChild(safeLink(row.changelog, "Changelog"));
    links.appendChild(document.createTextNode(" "));
  }
  if (row.advisory) links.appendChild(safeLink(row.advisory, "Security advisories"));
  if (links.childNodes.length) card.appendChild(links);
  if (!isAdmin()) return card;
  const actions = el("div", null, "actions");
  if (row.updatable && (row.status === "available" || row.kind === "signatures")) {
    const update = el("button", row.kind === "signatures" ? "Update signatures" : "Update");
    update.type = "button";
    update.addEventListener("click", function () {
      confirmed("UPDATE", "Back up and update " + row.name + " to the recorded pin. Type UPDATE.", function () {
        return call("components.update", { id: row.id, confirm: "UPDATE" });
      }).then(function (result) {
        if (result) return loadUpdates();
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
    actions.appendChild(update);
  }
  if (row.updatable && row.kind !== "signatures" && row.known && row.known.length) {
    const revert = el("button", "Revert");
    revert.type = "button";
    revert.className = "secondary";
    revert.addEventListener("click", function () {
      confirmed("REVERT", "Restore the previous pin for " + row.name + ". Type REVERT.", function () {
        return call("components.revert", { id: row.id, confirm: "REVERT" });
      }).then(function (result) {
        if (result) return loadUpdates();
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
    actions.appendChild(revert);
  }
  card.appendChild(actions);
  return card;
}

function renderComponents(rows, history) {
  const list = document.getElementById("component-list");
  clear(list);
  componentGroups(rows || []).forEach(function (group) {
    const table = el("table");
    const head = el("tr");
    ["Component", "Installed", "Latest", "Status", ""].forEach(function (name) { head.appendChild(el("th", name)); });
    const thead = el("thead");
    thead.appendChild(head);
    table.appendChild(thead);
    const body = el("tbody");
    group.rows.forEach(function (row) {
      const line = el("tr");
      line.appendChild(el("td", row.name || row.id || ""));
      line.appendChild(el("td", row.installed || "unknown"));
      line.appendChild(el("td", row.latest || row.installed || "unknown"));
      line.appendChild(el("td", row.status || ""));
      const actions = el("td");
      if (isAdmin()) {
        const card = componentCard(row);
        const buttons = card.querySelector(".actions");
        if (buttons) actions.appendChild(buttons);
      }
      line.appendChild(actions);
      body.appendChild(line);
    });
    table.appendChild(body);
    if (group.title === "Libraries") {
      const details = el("details");
      details.open = false;
      const summary = el("summary", "Libraries (" + group.rows.length + ")");
      details.appendChild(summary);
      details.appendChild(table);
      list.appendChild(details);
    } else {
      list.appendChild(el("h3", group.title));
      list.appendChild(table);
    }
  });
  const log = document.getElementById("component-history");
  clear(log);
  const table = el("table");
  const head = el("tr");
  ["When", "Component", "Action", "Result"].forEach(function (name) { head.appendChild(el("th", name)); });
  const thead = el("thead");
  thead.appendChild(head);
  table.appendChild(thead);
  const body = el("tbody");
  (history || []).forEach(function (row) {
    const line = el("tr");
    line.appendChild(el("td", row.at || ""));
    line.appendChild(el("td", row.id || ""));
    line.appendChild(el("td", row.action || ""));
    line.appendChild(el("td", (row.result || "") + (row.before ? " " + row.before + " to " + (row.after || "") : "")));
    body.appendChild(line);
  });
  if (!(history || []).length) {
    const line = el("tr");
    const cell = el("td", "No component updates are recorded.");
    cell.colSpan = 4;
    line.appendChild(cell);
    body.appendChild(line);
  }
  table.appendChild(body);
  log.appendChild(table);
}

function loadUpdates() {
  return call("updates.status").then(function (result) {
    const product = result.product || {};
    const line = document.getElementById("product-line");
    if (line) {
      line.textContent = "Wingman " + (product.version || "unknown") + " · git " + (product.commit || "unavailable");
    }
    renderComponents(result.components || [], result.history || []);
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
    node.appendChild(el("p", result.updates_open ? "The online window is open." : "The online window is closed. Registries are not in the standing allowlist.", "note"));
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
    document.getElementById("smtp-port").value = result.smtp_port || "587";
    document.getElementById("smtp-security").value = result.smtp_security || "starttls";
    document.getElementById("smtp-tls-verify").checked = result.smtp_tls_verify !== false;
    document.getElementById("smtp-ca").value = result.smtp_ca_file || "";
    document.getElementById("smtp-from").value = result.smtp_from || "";
    document.getElementById("smtp-to").value = result.smtp_to || "";
    document.getElementById("smtp-user").value = result.smtp_user || "";
    const password = document.getElementById("smtp-password");
    password.value = "";
    password.placeholder = result.smtp_password_set ? "A password is already saved" : "";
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
    return call("memory.policy_get");
  }).then(function (policy) {
    if (!policy) return;
    document.getElementById("memory-enabled").checked = !!policy.enabled;
    document.getElementById("memory-toggle").checked = !!policy.user_can_toggle;
    document.getElementById("memory-root").value = policy.storage_root || "";
    document.getElementById("memory-state").textContent = policy.enabled
      ? "Memory is allowed. Each person only sees their own notes."
      : "Memory is off. Existing notes stay on disk and are not added to new chats.";
  });
}

function modelsForRole(status, role) {
  const rows = status.options || [];
  return rows.filter(function (row) {
    if (role && row.roles && row.roles.indexOf(role) < 0) return false;
    if (row.fits === false) return false;
    return true;
  });
}

function fillRoleModels(status) {
  const roleSelect = document.getElementById("role-name");
  const modelSelect = document.getElementById("role-model");
  if (!modelSelect) return;
  const role = roleSelect ? roleSelect.value : "";
  const currentModel = modelSelect.value;
  clear(modelSelect);
  modelsForRole(status, role).forEach(function (row) {
    const label = row.id + (row.downloaded ? " — downloaded" : "");
    const option = el("option", label);
    option.value = row.id;
    modelSelect.appendChild(option);
  });
  if (currentModel) modelSelect.value = currentModel;
}

function renderRoles(status) {
  window.wingmanModelStatus = status || {};
  const note = document.getElementById("role-us-only");
  if (note) {
    note.textContent = status.us_only
      ? "US-only is on. This server refuses a model whose maker is not a US company."
      : "US-only is off. Models from other countries stay in the catalog and can be selected.";
  }
  const roles = status.roles || {};
  const names = Object.keys(roles);
  const roleSelect = document.getElementById("role-name");
  const modelSelect = document.getElementById("role-model");
  if (roleSelect) {
    const current = roleSelect.value;
    clear(roleSelect);
    names.forEach(function (name) {
      const option = el("option", name + " (" + ((roles[name] || {}).alias || "") + ")");
      option.value = name;
      roleSelect.appendChild(option);
    });
    if (current) roleSelect.value = current;
    roleSelect.onchange = function () { fillRoleModels(status); };
  }
  if (modelSelect) fillRoleModels(status);
  const list = document.getElementById("role-list");
  if (!list) return;
  clear(list);
  if (!names.length) {
    list.appendChild(el("p", "No roles are recorded yet.", "note"));
    return;
  }
  const table = el("table");
  const head = el("tr");
  ["Role", "Stable name", "Model"].forEach(function (name) {
    head.appendChild(el("th", name));
  });
  table.appendChild(el("thead", null)).appendChild(head);
  const body = el("tbody");
  names.forEach(function (name) {
    const row = roles[name] || {};
    const line = el("tr");
    line.appendChild(el("td", name));
    line.appendChild(el("td", row.alias || ""));
    line.appendChild(el("td", row.model || "Not set"));
    body.appendChild(line);
  });
  table.appendChild(body);
  list.appendChild(table);
}

function renderLibrary(result) {
  const node = document.getElementById("library-list");
  clear(node);
  const rows = (result && result.models) || [];
  if (!rows.length) {
    node.appendChild(el("p", "No catalog model matches those filters.", "note"));
    return;
  }
  const table = el("table");
  const head = el("tr");
  ["Model", "Maker", "Country", "Roles", "Engine", "Quant", "Size", "Memory", "Context", "Licence", "On server", "Update"].forEach(function (name) {
    head.appendChild(el("th", name));
  });
  table.appendChild(el("thead", null)).appendChild(head);
  const body = el("tbody");
  rows.forEach(function (row) {
    const line = el("tr");
    line.appendChild(el("td", row.id || ""));
    line.appendChild(el("td", row.maker || ""));
    line.appendChild(el("td", (row.country || "") + (row.hq_country ? " (" + row.hq_country + ")" : "")));
    line.appendChild(el("td", (row.roles || []).join(", ")));
    line.appendChild(el("td", row.engine || ""));
    line.appendChild(el("td", row.quant || ""));
    line.appendChild(el("td", (row.size_gb || "") + " GB"));
    line.appendChild(el("td", (row.min_memory_gb || "") + " GB"));
    line.appendChild(el("td", String(row.context || "")));
    const licence = el("td", row.licence || "");
    if (row.non_commercial) {
      licence.appendChild(document.createTextNode(" "));
      licence.appendChild(el("span", "Non-commercial", "badge warn"));
    }
    if (row.license_note) {
      licence.appendChild(el("div", row.license_note, "note"));
    }
    line.appendChild(licence);
    line.appendChild(el("td", row.downloaded ? "Downloaded" : "Not downloaded"));
    const update = el("td", row.update_available ? "Update available" : "");
    if (row.update_available) {
      const button = el("button", "Update");
      button.type = "button";
      button.addEventListener("click", function () {
        const reason = (document.getElementById("update-reason").value || "").trim();
        confirmed(row.id, "This downloads the pinned revision and checks every file hash. Type the model name.", function () {
          return call("models.update", { name: row.id, confirm: row.id, reason: reason || "Pinned catalog update" });
        });
      });
      update.appendChild(button);
    }
    line.appendChild(update);
    body.appendChild(line);
  });
  table.appendChild(body);
  node.appendChild(table);
}

function confirmReady() {
  const phrase = document.getElementById("confirm-input").value === confirmPhrase;
  const code = (document.getElementById("confirm-totp").value || "").replace(/\s/g, "");
  document.getElementById("confirm-ok").disabled = !(phrase && /^\d{6,8}$/.test(code));
}

document.getElementById("confirm-input").addEventListener("input", confirmReady);
document.getElementById("confirm-totp").addEventListener("input", confirmReady);
document.getElementById("confirm-ok").addEventListener("click", function () {
  const code = (document.getElementById("confirm-totp").value || "").replace(/\s/g, "");
  if (document.getElementById("confirm-input").value === confirmPhrase && /^\d{6,8}$/.test(code)) finishConfirm(true);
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
    showApp(result.upn, result.groups);
  }).catch(function (err) {
    error.hidden = false;
    error.textContent = err.message;
  });
});

document.getElementById("nav-toggle").addEventListener("click", function () {
  const nav = document.querySelector(".sidebar");
  if (nav) nav.classList.toggle("open");
});
document.getElementById("logout").addEventListener("click", function () {
  api("/admin/api/logout", {}).then(function () { showLogin(); }).catch(function () { showLogin(); });
});

let brandView = null;

function applyBrand(view) {
  if (!view) return;
  brandView = view;
  const name = view.assistant_name || "Wingman";
  document.title = name + " admin";
  const loginTitle = document.getElementById("login-title");
  if (loginTitle) loginTitle.textContent = name + " admin";
  const appTitle = document.getElementById("app-title");
  if (appTitle) appTitle.textContent = name + " admin";
  const nav = document.getElementById("nav-brand");
  if (nav) nav.textContent = view.organization_name || name;
  const message = document.getElementById("login-message");
  if (message) {
    message.hidden = !view.sign_in_message;
    message.textContent = view.sign_in_message || "";
  }
  const footer = [view.footer || "", view.support_contact ? "Support: " + view.support_contact : ""].filter(Boolean).join(" ");
  const loginFooter = document.getElementById("login-footer");
  if (loginFooter) loginFooter.textContent = footer;
  const live = document.getElementById("brand-footer-live");
  if (live) live.textContent = footer;
  const theme = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  const assets = view.assets || {};
  const logoUrl = theme === "dark" && assets.logo_dark ? assets.logo_dark : assets.logo_light;
  ["login-logo", "nav-logo"].forEach(function (id) {
    const img = document.getElementById(id);
    if (!img) return;
    const mark = document.getElementById("login-mark");
    if (!logoUrl) {
      img.hidden = true;
      img.removeAttribute("src");
      if (mark && id === "login-logo") mark.hidden = false;
      return;
    }
    if (mark && id === "login-logo") mark.hidden = true;
    img.hidden = false;
    img.alt = view.organization_name || name;
    img.src = logoUrl;
  });
  const css = document.getElementById("brand-css");
  if (css) css.href = "/admin/brand.css?v=" + Date.now();
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  const button = document.getElementById("theme-toggle");
  if (button) button.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
  if (button) button.textContent = theme === "dark" ? "Light theme" : "Dark theme";
  try { localStorage.setItem("wingman-theme", theme); } catch (err) { /* the page still switches */ }
  if (brandView) applyBrand(brandView);
}

try {
  const savedTheme = localStorage.getItem("wingman-theme") || localStorage.getItem("localdesk-theme");
  applyTheme(savedTheme === "dark" ? "dark" : "light");
} catch (err) {
  applyTheme("light");
}
document.getElementById("theme-toggle").addEventListener("click", function () {
  const current = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
  applyTheme(current);
});

function applyContrast(on) {
  if (on) document.documentElement.setAttribute("data-contrast", "high");
  else document.documentElement.removeAttribute("data-contrast");
  const button = document.getElementById("contrast-toggle");
  if (button) {
    button.setAttribute("aria-pressed", on ? "true" : "false");
    button.textContent = on ? "Standard contrast" : "High contrast";
  }
  try { localStorage.setItem("wingman-contrast", on ? "high" : "standard"); } catch (err) { /* the page still switches */ }
}

function applySize(large) {
  if (large) document.documentElement.setAttribute("data-size", "large");
  else document.documentElement.removeAttribute("data-size");
  const button = document.getElementById("size-toggle");
  if (button) {
    button.setAttribute("aria-pressed", large ? "true" : "false");
    button.textContent = large ? "Standard text" : "Larger text";
  }
  try { localStorage.setItem("wingman-size", large ? "large" : "standard"); } catch (err) { /* the page still switches */ }
}

try {
  applyContrast(localStorage.getItem("wingman-contrast") === "high");
  applySize(localStorage.getItem("wingman-size") === "large");
} catch (err) {
  applyContrast(false);
  applySize(false);
}
document.getElementById("contrast-toggle").addEventListener("click", function () {
  applyContrast(document.documentElement.getAttribute("data-contrast") !== "high");
});
document.getElementById("size-toggle").addEventListener("click", function () {
  applySize(document.documentElement.getAttribute("data-size") !== "large");
});
document.getElementById("source-type").addEventListener("change", showSourceFields);
document.getElementById("source-test").addEventListener("click", function () {
  const payload = sourcePayload();
  call("sources.save", payload).then(function (saved) {
    document.getElementById("source-id").value = saved.id;
    return call("sources.test", { id: saved.id });
  }).then(function (result) {
    document.getElementById("source-message").textContent = result.message || "Test finished.";
    showStatus(result.ok === false ? result.message : "Connection check finished.", result.ok === false ? "bad" : "ok");
    return loadSources();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("source-save").addEventListener("click", function () {
  call("sources.save", sourcePayload()).then(function (saved) {
    document.getElementById("source-id").value = saved.id;
    showStatus("Saved " + saved.name + ".", "ok");
    return loadSources();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("source-resume").addEventListener("click", function () {
  const id = document.getElementById("source-id").value.trim();
  if (!id) {
    showStatus("Choose a source first.", "bad");
    return;
  }
  call("sources.pause", { id: id, paused: false }).then(function () {
    showStatus("That source will be read again on the next sync.", "ok");
    return loadSources();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("source-pause").addEventListener("click", function () {
  const id = document.getElementById("source-id").value;
  if (!id) {
    showStatus("Save the source first.", "bad");
    return;
  }
  call("sources.pause", { id: id, paused: true }).then(function () {
    showStatus("Paused. Scheduled sync will skip it.", "ok");
    return loadSources();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("source-reindex").addEventListener("click", function () {
  const id = document.getElementById("source-id").value;
  if (!id) {
    showStatus("Save the source first.", "bad");
    return;
  }
  call("sources.reindex", { id: id }).then(function (result) {
    document.getElementById("source-message").textContent = result.message || "Reindex finished.";
    showStatus(result.message || "Reindex finished.", "ok");
    return loadSources();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("source-remove").addEventListener("click", function () {
  const id = document.getElementById("source-id").value;
  const name = document.getElementById("source-name").value.trim();
  if (!id || !name) {
    showStatus("Choose a saved source first.", "bad");
    return;
  }
  confirmed(name, "This removes the source and purges its indexed files. Type the source name.", function () {
    return call("sources.remove", { id: id, confirm: name }).then(function () {
      document.getElementById("source-id").value = "";
      return loadSources();
    });
  }).catch(function (error) { showStatus(error.message, "bad"); });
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
    link.download = "wingman-audit.csv";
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
  const reason = chatReason();
  if (reason.length < 3) {
    showStatus("Give a reason before doing this.", "bad");
    return;
  }
  confirmed(upn, "This disables " + upn + " and plans the offboarding steps. Type their email.", function () {
    return call("access.disable", { upn: upn, confirm: upn, reason: reason });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("account-reset").addEventListener("click", function () {
  const email = document.getElementById("reset-email").value.trim().toLowerCase();
  if (!email.includes("@")) {
    showStatus("Name the person's email address.", "bad");
    return;
  }
  confirmed(email, "This resets the password and authenticator for " + email + ". Type the email.", function () {
    return call("account.reset", { email: email, confirm: email }).then(function (result) {
      const node = document.getElementById("reset-result");
      clear(node);
      node.appendChild(el("p", result.note || ""));
      if (result.password) node.appendChild(el("p", "One-time password: " + result.password));
      if (result.totp_secret) node.appendChild(el("p", "Authenticator secret: " + result.totp_secret));
    });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("signout-all").addEventListener("click", function () {
  const reason = chatReason();
  if (reason.length < 3) {
    showStatus("Give a reason before doing this.", "bad");
    return;
  }
  confirmed("sign out everyone", "This signs every chat out. Type sign out everyone.", function () {
    return call("chat.revoke_all", { confirm: "sign out everyone", reason: reason }).then(loadAccess);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("session-save").addEventListener("click", function () {
  call("chat.settings_save", {
    session_hours: selected("session-hours"),
    idle_minutes: selected("idle-minutes"),
    grace_minutes: selected("grace-minutes"),
  }).then(function () {
    showStatus("Session limits saved. A longer chat token applies after the next restart.", "ok");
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
document.getElementById("model-test").addEventListener("click", async function () {
  try {
    const result = await settle(await call("models.test"));
    const problem = failedResult(result);
    const failed = Boolean(problem) || result.ok === false;
    showStatus(problem || result.note || (failed ? "The model did not answer." : "The model answered."), failed ? "bad" : "ok");
  } catch (error) {
    showStatus(error.message, "bad");
  }
});
document.getElementById("model-install").addEventListener("click", function () {
  const name = document.getElementById("model-name").value;
  confirmed(name, "This downloads " + name + " onto this server. Type the model name.", function () {
    return call("models.install", { name: name, confirm: name });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("model-default").addEventListener("click", function () {
  const name = document.getElementById("model-name").value;
  const engine = selected("engine");
  confirmed(name, "New chats will use " + name + " after replies already running finish. Type the model name.", function () {
    return call("models.default", { name: name, engine: engine, confirm: name }).then(function (result) {
      const phase = (result.swap || {}).phase || "steady";
      showStatus(phase === "draining" ? "Replies in progress will finish on the old model. New ones wait." : "This is now the model for everyone.", "ok");
      return loadModels();
    });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("library-filter").addEventListener("click", function () {
  call("models.library", libraryFilters()).then(renderLibrary).catch(function (error) { showStatus(error.message, "bad"); });
});
function paintNetwork(status) {
  const badge = document.getElementById("network-badge");
  if (!badge) return;
  const mode = status && status.mode;
  badge.hidden = false;
  clear(badge);
  if (!mode) {
    badge.className = "network-badge unknown";
    badge.appendChild(document.createTextNode("Network mode unknown, check the server"));
    return;
  }
  badge.className = "network-badge " + mode;
  if (mode === "online") badge.appendChild(document.createTextNode("Online"));
  else if (mode === "window") {
    const left = Number(status.remaining_seconds) || 0;
    const hours = Math.floor(left / 3600);
    const minutes = Math.floor((left % 3600) / 60);
    badge.appendChild(document.createTextNode("Online window " + hours + "h " + minutes + "m "));
    const close = el("button", "Close now");
    close.type = "button";
    close.addEventListener("click", function () {
      confirmed("AIRGAP", "Close the online window and return to air-gapped.", function () {
        return call("network.set", { mode: "airgap", confirm: "AIRGAP", reason: "Close now" });
      }).then(paintNetworkFromServer);
    });
    badge.appendChild(close);
  } else badge.appendChild(document.createTextNode("Air-gapped"));
}

function paintNetworkFromServer() {
  call("network.status").then(paintNetwork).catch(function () { paintNetwork(null); });
}

document.getElementById("catalog-refresh").addEventListener("click", function () {
  confirmed("REFRESH", "Fetch the signed catalog. Type REFRESH.", function () {
    return call("catalog.refresh", {});
  }).then(function () { return loadModels(); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("role-set").addEventListener("click", function () {
  const role = document.getElementById("role-name").value;
  const name = document.getElementById("role-model").value;
  const rows = (window.wingmanModelStatus && window.wingmanModelStatus.options) || [];
  const chosen = rows.find(function (row) { return row.id === name; });
  if (chosen && chosen.roles && chosen.roles.indexOf(role) < 0) {
    showStatus(name + " is not offered for the " + role + " role.", "bad");
    return;
  }
  confirmed(name, "The stable name for " + role + " stays the same. Type the model name to put " + name + " behind it.", function () {
    return call("models.set_role", { role: role, name: name, confirm: name }).then(function () {
      showStatus("That role now uses " + name + ".", "ok");
      return loadModels();
    });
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
  if (!path) {
    showStatus("Type the file path before reindexing.", "bad");
    return;
  }
  confirmed(path, "The next pass will read this file again. Type the path.", function () {
    return call("docs.reindex", { path: path, confirm: path }).then(loadDocs);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("components-check").addEventListener("click", function () {
  call("components.check", {}).then(function () {
    showStatus("Checked the recorded feed. No registry was contacted.", "ok");
    return loadUpdates();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("components-update-all").addEventListener("click", function () {
  confirmed("UPDATE ALL", "Back up once, then apply every recorded digest. A failed check restores the set. Type UPDATE ALL.", function () {
    return call("components.update_all", { confirm: "UPDATE ALL" });
  }).then(function (result) {
    if (result) return loadUpdates();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("updates-apply").addEventListener("click", function () {
  confirmed("APPLY", "This backs up, applies the pinned update, and rolls back if health fails. Type APPLY.", function () {
    return call("updates.apply", { confirm: "APPLY" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("backups-run").addEventListener("click", function () {
  call("backups.run").then(settle).then(function (result) {
    const problem = failedResult(result);
    if (problem || !result || result.ran === false) {
      showStatus(problem || (result && result.note) || "The backup did not run.", "bad");
      return null;
    }
    showStatus("Backup finished.", "ok");
    return loadBackups();
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("backups-restore").addEventListener("click", function () {
  const snapshot = document.getElementById("snapshot").value.trim();
  confirmed("RESTORE", "This stops the assistant, replaces the database and files from snapshot " + snapshot + ", and starts the assistant again. Type RESTORE.", function () {
    return call("backups.restore", { snapshot: snapshot, confirm: "RESTORE" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("alerts-save").addEventListener("click", function () {
  confirmed("SAVE", "This changes where alerts are sent. Type SAVE.", function () {
    return call("alerts.save", {
      channel: selected("channel") || "dashboard",
      smtp_host: document.getElementById("smtp-host").value,
      smtp_port: document.getElementById("smtp-port").value,
      smtp_security: document.getElementById("smtp-security").value,
      smtp_tls_verify: document.getElementById("smtp-tls-verify").checked,
      smtp_ca_file: document.getElementById("smtp-ca").value.trim(),
      smtp_from: document.getElementById("smtp-from").value,
      smtp_to: document.getElementById("smtp-to").value,
      smtp_user: document.getElementById("smtp-user").value,
      smtp_password: document.getElementById("smtp-password").value,
      syslog_host: document.getElementById("syslog-host").value,
      confirm: "SAVE",
    }).then(function () {
      document.getElementById("smtp-password").value = "";
      return loadAlerts();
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
document.getElementById("memory-save").addEventListener("click", function () {
  confirmed("SAVE", "This changes whether people can keep a private note. Type SAVE.", function () {
    return call("memory.policy_save", {
      enabled: document.getElementById("memory-enabled").checked,
      user_can_toggle: document.getElementById("memory-toggle").checked,
      storage_root: document.getElementById("memory-root").value.trim(),
      confirm: "SAVE",
    }).then(loadSettings);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("privacy-export").addEventListener("click", function () {
  const email = document.getElementById("privacy-email").value.trim();
  call("privacy.export", { email: email }).then(function (result) {
    showStatus("Record for " + (result.email || email) + ". Chat text is not in this export.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("privacy-erase").addEventListener("click", function () {
  const email = document.getElementById("privacy-email").value.trim();
  if (!email || email.indexOf("@") < 0) {
    showStatus("Type the person's email before erasing.", "bad");
    return;
  }
  confirmed(email, "This deletes that person's chats, including ones still inside the retention window. Type the email.", function () {
    return call("privacy.erase", { email: email, confirm: email, reason: "Erased from the admin console" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("privacy-purge").addEventListener("click", function () {
  confirmed("PURGE", "This deletes chats older than the retention window, except legal holds. Type PURGE.", function () {
    return call("privacy.purge", { confirm: "PURGE" }).then(function (result) {
      const node = document.getElementById("purge-result");
      clear(node);
      node.appendChild(el("p", result.note || ""));
    });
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
  if (!target) {
    showStatus("Type the person, group, or collection before releasing the hold.", "bad");
    return;
  }
  confirmed(target, "Releasing a hold lets retention delete matching chats again. Type the name.", function () {
    return call("holds.release", {
      target: target,
      reason: document.getElementById("hold-reason").value,
      confirm: target,
    }).then(loadSettings);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
function skillReason() {
  return document.getElementById("skill-reason").value.trim();
}

function isAdmin() {
  return (window.wingmanGroups || []).indexOf("Wingman-Admins") !== -1;
}

function scanLines(report) {
  const lines = [];
  if (!report || report.score == null && !report.recommendation) return lines;
  const score = report.score == null ? "not scored" : String(report.score);
  lines.push("Risk score " + score + " of 100. " + (report.severity || "") + ". " + (report.recommendation || ""));
  (report.findings || []).forEach(function (row) {
    lines.push((row.id || "finding") + " " + (row.severity || "") + " " + (row.category || "") + " " + (row.detail || ""));
  });
  return lines;
}

function skillCard(skill, pending) {
  const card = el("div", null, "card");
  const where = skill.scope === "org" ? "whole organization" : (skill.group || "no group");
  card.appendChild(el("p", (skill.title || "Untitled") + " — " + (skill.owner || "unknown owner")));
  card.appendChild(el("p", skill.id || "", "note"));
  card.appendChild(el("p", "Group: " + where + ". Version " + skill.version + ". Used " + (skill.usage || 0) + " times.", "note"));
  scanLines(skill.skillspector).forEach(function (line) {
    card.appendChild(el("p", line, "note"));
  });
  if (skill.skillspector_llm && skill.skillspector_llm.recommendation) {
    card.appendChild(el("p", "Local model review: " + scanLines(skill.skillspector_llm)[0], "note"));
  }
  (skill.history || []).forEach(function (row) {
    card.appendChild(el("p", "Version " + row.version + " " + (row.status || "") + " " + (row.at || "") + " " + (row.note || ""), "note"));
  });
  (skill.findings || []).forEach(function (row) {
    card.appendChild(el("p", row.detail || row.kind, "note"));
  });
  if (skill.diff) card.appendChild(el("pre", skill.diff));
  if (skill.status === "blocked") {
    card.appendChild(el("p", "Blocked by the scanner. It cannot be approved.", "note"));
  } else if (pending) {
    const approve = el("button", "Approve");
    approve.type = "button";
    approve.addEventListener("click", function () {
      call("skills.approve", { id: skill.id }).then(loadSkills).catch(function (error) { showStatus(error.message, "bad"); });
    });
    const reject = el("button", "Reject");
    reject.type = "button";
    reject.className = "danger";
    reject.addEventListener("click", function () {
      if (skillReason().length < 3) {
        showStatus("Give a reason before doing this.", "bad");
        return;
      }
      call("skills.reject", { id: skill.id, reason: skillReason() }).then(loadSkills).catch(function (error) { showStatus(error.message, "bad"); });
    });
    const changes = el("button", "Request changes");
    changes.type = "button";
    changes.className = "secondary";
    changes.addEventListener("click", function () {
      if (skillReason().length < 3) {
        showStatus("Give a reason before doing this.", "bad");
        return;
      }
      call("skills.changes", { id: skill.id, reason: skillReason() }).then(loadSkills).catch(function (error) { showStatus(error.message, "bad"); });
    });
    card.appendChild(approve);
    card.appendChild(reject);
    card.appendChild(changes);
    if (isAdmin()) {
      const review = el("button", "Local model review");
      review.type = "button";
      review.className = "secondary";
      review.addEventListener("click", function () {
        confirmed("REVIEW", "This sends the skill text to the model on this server. It does not use a cloud model. Type REVIEW.", function () {
          return call("skillspector.review", { id: skill.id, confirm: "REVIEW" }).then(loadSkills);
        }).catch(function (error) { showStatus(error.message, "bad"); });
      });
      card.appendChild(review);
    }
  }
  if (skill.status === "approved") {
    const revoke = el("button", "Unshare");
    revoke.type = "button";
    revoke.className = "danger";
    revoke.addEventListener("click", function () {
      if (skillReason().length < 3) {
        showStatus("Give a reason before doing this.", "bad");
        return;
      }
      confirmed(skill.id, "This unshares the skill for everyone. Type the skill id.", function () {
        return call("skills.revoke", { id: skill.id, reason: skillReason() }).then(loadSkills);
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
    card.appendChild(revoke);
  }
  return card;
}

function loadSkills() {
  return Promise.all([
    call("skills.pending"),
    call("skills.library"),
    call("skills.notices"),
    call("skills.approvers.get"),
    call("skillspector.policy.get"),
  ]).then(function (parts) {
    const pending = document.getElementById("skills-pending");
    clear(pending);
    const waiting = parts[0].skills || [];
    const blocked = parts[0].blocked || [];
    if (!waiting.length && !blocked.length) pending.appendChild(el("p", "Nothing is waiting for approval.", "note"));
    waiting.forEach(function (skill) { pending.appendChild(skillCard(skill, true)); });
    blocked.forEach(function (skill) { pending.appendChild(skillCard(skill, false)); });
    const policy = parts[4] || {};
    const block = document.getElementById("skillspector-block");
    if (block && policy.block_at) block.value = policy.block_at;
    const llm = document.getElementById("skillspector-llm");
    if (llm) llm.checked = !!policy.llm_local;
    const pin = document.getElementById("skillspector-pin");
    if (pin) pin.textContent = "Pinned SkillSpector " + (policy.approved_version || "") + " " + (policy.approved_commit || "");
    const library = document.getElementById("skills-library");
    clear(library);
    const shared = parts[1].skills || [];
    if (!shared.length) library.appendChild(el("p", "No skill is shared yet.", "note"));
    shared.forEach(function (skill) { library.appendChild(skillCard(skill, false)); });
    const notices = document.getElementById("skills-notices");
    clear(notices);
    const rows = parts[2].notices || [];
    if (!rows.length) notices.appendChild(el("p", "No approval notice is stored yet.", "note"));
    rows.forEach(function (row) {
      notices.appendChild(el("p", (row.at || "") + " " + (row.message || "") + " " + ((row.recipients || []).join(", ")), "note"));
    });
    const list = document.getElementById("skills-approver-list");
    clear(list);
    const approvers = parts[3].approvers || {};
    const names = Object.keys(approvers);
    if (!names.length) list.appendChild(el("p", "No team lead is named yet.", "note"));
    names.forEach(function (group) {
      list.appendChild(el("p", group + ": " + (approvers[group] || []).join(", ")));
    });
  });
}

document.getElementById("skillspector-save").addEventListener("click", function () {
  const block = document.getElementById("skillspector-block").value;
  confirmed("SAVE", "This changes which scanner results are blocked. Type SAVE.", function () {
    return call("skillspector.policy.save", {
      block_at: block,
      llm_local: document.getElementById("skillspector-llm").checked,
      confirm: "SAVE",
    }).then(loadSkills);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

document.getElementById("skillspector-update").addEventListener("click", function () {
  confirmed("UPDATE", "This approves the pinned SkillSpector and scans shared skills and connectors again. Type UPDATE.", function () {
    return call("skillspector.update", { confirm: "UPDATE" }).then(loadSkills);
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

document.getElementById("skill-approvers-save").addEventListener("click", function () {
  const group = document.getElementById("skill-approver-group").value.trim();
  const emails = document.getElementById("skill-approver-emails").value.split(",").map(function (item) { return item.trim(); }).filter(Boolean);
  if (!group) {
    showStatus("Name the group before saving approvers.", "bad");
    return;
  }
  confirmed(group, "This replaces the team leads for " + group + ". Type the group name.", function () {
    return call("skills.approvers.save", { group: group, emails: emails, confirm: group }).then(loadSkills);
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

function loadConnections() {
  return Promise.all([call("connections.catalog"), call("connections.list")]).then(function (parts) {
    const catalogNode = document.getElementById("connections-catalog");
    clear(catalogNode);
    const select = document.getElementById("connection-product");
    clear(select);
    (parts[0].catalog || []).forEach(function (item) {
      const row = el("p");
      row.appendChild(el("strong", item.title));
      const detail = item.url ? item.url : "Your own Salesforce address";
      row.appendChild(document.createTextNode(" — " + detail + ". " + (item.note || "")));
      catalogNode.appendChild(row);
      const option = el("option", item.title);
      option.value = item.id;
      select.appendChild(option);
    });
    const list = document.getElementById("connections-list");
    clear(list);
    const rows = parts[1].connections || [];
    if (!rows.length) list.appendChild(el("p", "No connections yet."));
    rows.forEach(function (item) {
      const row = el("p");
      const mode = item.read_only ? "read only" : "writes allowed";
      const state = item.status || (item.enabled ? "approved" : "pending");
      row.appendChild(el("span", item.title + " for " + item.owner + " (" + mode + ", " + state + ")"));
      scanLines(item.skillspector).forEach(function (line) {
        row.appendChild(el("p", line, "note"));
      });
      if (state === "pending" && isAdmin()) {
        const approve = el("button", "Approve connection");
        approve.type = "button";
        approve.addEventListener("click", function () {
          confirmed("APPROVE", "Approve " + item.title + " after reading the scanner result. Type APPROVE.", function () {
            return call("connections.approve", { id: item.id, confirm: "APPROVE" }).then(loadConnections);
          }).catch(function (error) { showStatus(error.message, "bad"); });
        });
        row.appendChild(document.createTextNode(" "));
        row.appendChild(approve);
      }
      if (state === "blocked") {
        row.appendChild(el("p", "Blocked by the scanner. It cannot be approved.", "note"));
      }
      const button = el("button", "Disconnect");
      button.type = "button";
      button.addEventListener("click", function () {
        askConfirm("DISCONNECT", "Remove the token for " + item.title + "?").then(function (ok) {
          if (!ok) return;
          call("connections.disconnect", { id: item.id, confirm: "DISCONNECT" }).then(loadConnections).catch(function (error) {
            showStatus(error.message, "bad");
          });
        });
      });
      row.appendChild(document.createTextNode(" "));
      row.appendChild(button);
      list.appendChild(row);
    });
  });
}

document.getElementById("connection-save").addEventListener("click", function () {
  const write = document.getElementById("connection-write").checked;
  const save = function (phrase) {
    return call("connections.save", {
      product: document.getElementById("connection-product").value,
      org_url: document.getElementById("connection-org").value,
      token: document.getElementById("connection-token").value,
      allow_groups: document.getElementById("connection-groups").value,
      read_only: !write,
      confirm: phrase,
    }).then(function () {
      document.getElementById("connection-token").value = "";
      showStatus("Connection saved. The token was not shown again.", "ok");
      return loadConnections();
    });
  };
  const pending = write
    ? askConfirm("ALLOW WRITE", "This connection will be allowed to change data in that app.")
    : askConfirm("SAVE", "Store this read-only connection.");
  pending.then(function (ok) {
    if (!ok) return null;
    return save(write ? "ALLOW WRITE" : "SAVE");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

function loadBranding() {
  return call("branding.get").then(function (result) {
    const row = result.branding || {};
    document.getElementById("brand-org").value = row.organization_name || "";
    document.getElementById("brand-assistant").value = row.assistant_name || "Wingman";
    document.getElementById("brand-accent").value = row.accent || "#1d4ed8";
    document.getElementById("brand-primary").value = row.primary || "#1e3a8a";
    document.getElementById("brand-signin").value = row.sign_in_message || "";
    document.getElementById("brand-welcome").value = row.welcome || "";
    document.getElementById("brand-support").value = row.support_contact || "";
    document.getElementById("brand-footer").value = row.footer || "";
    document.getElementById("brand-reference").value = "";
    document.querySelectorAll('input[name="brand-exception"]').forEach(function (node) {
      node.checked = node.value === (row.license_exception || "");
    });
    document.getElementById("branding-state").textContent = row.chat && row.chat.note ? row.chat.note : "";
    applyBrand(row);
  });
}

function readAdminFile(input) {
  const file = input.files && input.files[0];
  if (!file) return Promise.resolve("");
  if (file.size > 120000) return Promise.reject(new Error("That image is too large."));
  return new Promise(function (resolve, reject) {
    const reader = new FileReader();
    reader.onload = function () {
      const text = String(reader.result || "");
      resolve(text.indexOf(",") >= 0 ? text.split(",").slice(1).join(",") : "");
    };
    reader.onerror = function () { reject(new Error("That image could not be read.")); };
    reader.readAsDataURL(file);
  });
}

document.getElementById("branding-save").addEventListener("click", function () {
  const kind = (document.querySelector('input[name="brand-exception"]:checked') || {}).value || "";
  askConfirm("SAVE", "Save branding. The chat name changes only when a license exception is recorded.").then(function (ok) {
    if (!ok) return;
    Promise.all([
      readAdminFile(document.getElementById("brand-logo-light")),
      readAdminFile(document.getElementById("brand-logo-dark")),
      readAdminFile(document.getElementById("brand-favicon")),
    ]).then(function (files) {
      return call("branding.save", {
        organization_name: document.getElementById("brand-org").value,
        assistant_name: document.getElementById("brand-assistant").value,
        accent: document.getElementById("brand-accent").value,
        primary: document.getElementById("brand-primary").value,
        sign_in_message: document.getElementById("brand-signin").value,
        welcome: document.getElementById("brand-welcome").value,
        support_contact: document.getElementById("brand-support").value,
        footer: document.getElementById("brand-footer").value,
        license_exception: kind,
        exception_reference: document.getElementById("brand-reference").value,
        logo_light_b64: files[0],
        logo_dark_b64: files[1],
        favicon_b64: files[2],
        confirm: "SAVE",
      });
    }).then(function () {
      showStatus("Branding saved.", "ok");
      return loadBranding();
    }).catch(function (error) { showStatus(error.message, "bad"); });
  });
});

function loadCopilot() {
  return call("copilot.policy").then(function (result) {
    const policy = result.policy || {};
    const group = document.getElementById("copilot-group").value.trim();
    const flags = (policy.groups || {})[group] || {};
    document.getElementById("copilot-office").checked = !!flags.office;
    document.getElementById("copilot-meetings").checked = !!flags.meetings;
    document.getElementById("copilot-mail").checked = !!flags.mail;
    document.getElementById("copilot-analysis").checked = !!flags.analysis;
    document.getElementById("copilot-drafts").checked = !!policy.m365_drafts;
    const state = document.getElementById("copilot-state");
    const names = Object.keys(policy.groups || {});
    state.textContent = names.length ? "Groups with a saved choice: " + names.join(", ") : "No group is enabled yet.";
  });
}

document.getElementById("copilot-group").addEventListener("change", loadCopilot);

document.getElementById("copilot-save").addEventListener("click", function () {
  const group = document.getElementById("copilot-group").value.trim();
  if (!group) {
    showStatus("Name the directory group first.", "bad");
    return;
  }
  askConfirm("SAVE", "Save office, meeting, mail, and spreadsheet access for " + group + ". Drafts are never sent.").then(function (ok) {
    if (!ok) return;
    const previous = call("copilot.policy");
    previous.then(function (result) {
      const groups = (result.policy && result.policy.groups) || {};
      groups[group] = {
        office: document.getElementById("copilot-office").checked,
        meetings: document.getElementById("copilot-meetings").checked,
        mail: document.getElementById("copilot-mail").checked,
        analysis: document.getElementById("copilot-analysis").checked,
      };
      return call("copilot.save", {
        groups: groups,
        m365_drafts: document.getElementById("copilot-drafts").checked,
        confirm: "SAVE",
      });
    }).then(loadCopilot).then(function () {
      showStatus("Saved office, meeting, mail, and spreadsheet access for " + group + ".", "ok");
    }).catch(function (error) { showStatus(error.message, "bad"); });
  });
});

document.getElementById("copilot-template-save").addEventListener("click", function () {
  const file = document.getElementById("copilot-template-file").files[0];
  const group = document.getElementById("copilot-group").value.trim();
  if (!file || !group) {
    showStatus("Choose a group and a template file.", "bad");
    return;
  }
  const reader = new FileReader();
  reader.onload = function () {
    const text = String(reader.result || "");
    const content = text.indexOf(",") >= 0 ? text.split(",").slice(1).join(",") : "";
    askConfirm("SAVE", "Upload this template for " + group + ". It is scanned before it is kept.").then(function (ok) {
      if (!ok) return;
      call("copilot.template", {
        group: group,
        kind: document.getElementById("copilot-template-kind").value,
        content_b64: content,
        confirm: "SAVE",
      }).then(function () {
        showStatus("Template uploaded and scanned.", "ok");
      }).catch(function (error) { showStatus(error.message, "bad"); });
    });
  };
  reader.readAsDataURL(file);
});

function loadFeatures() {
  return call("features.status").then(function (result) {
    const node = document.getElementById("feature-list");
    clear(node);
    (result.features || []).forEach(function (row) {
      const card = el("article");
      card.appendChild(el("h3", row.name));
      card.appendChild(el("p", row.sentence));
      card.appendChild(el("p", (row.on ? "On. " : "Off. ") + (row.status || "")));
      card.appendChild(el("p", row.note || "", "note"));
      const actions = el("div", null, "actions");
      const button = el("button", row.on ? "Turn off" : "Turn on");
      button.type = "button";
      button.addEventListener("click", function () {
        const word = row.on ? "OFF" : "ON";
        confirmed(word, "Turn " + row.name + (row.on ? " off." : " on. ") + (row.note || ""), function () {
          return call("features.set", { id: row.id, on: !row.on, confirm: word });
        }).then(function (saved) {
          if (!saved) return;
          if (saved.warning) showStatus(saved.warning, "ok");
          return loadFeatures();
        }).catch(function (error) {
          showStatus(error.message + " Press the switch again to retry.", "bad");
          return loadFeatures();
        });
      });
      actions.appendChild(button);
      if (row.id === "speech") {
        const test = el("button", "Test transcription", "secondary");
        test.type = "button";
        test.addEventListener("click", function () {
          call("features.speech_test", {}).then(function (body) {
            showStatus(body.note || "The speech model is on this server.", "ok");
          }).catch(function (error) { showStatus(error.message, "bad"); });
        });
        actions.appendChild(test);
      }
      card.appendChild(actions);
      node.appendChild(card);
    });
  });
}

function paintNetworkPage(status) {
  const summary = document.getElementById("network-summary");
  const countdown = document.getElementById("network-countdown");
  if (!summary) return;
  const mode = status && status.mode;
  if (!mode) {
    summary.textContent = "Network mode is not known yet.";
    return;
  }
  if (mode === "window") {
    const left = Number(status.remaining_seconds) || 0;
    const hours = Math.floor(left / 3600);
    const minutes = Math.floor((left % 3600) / 60);
    summary.textContent = "An online window is open.";
    if (countdown) countdown.textContent = hours + " hours and " + minutes + " minutes remain.";
    return;
  }
  if (countdown) countdown.textContent = "";
  summary.textContent = mode === "online" ? "Online, allowlist only." : "Air-gapped. Outbound traffic stays on the standing list.";
}

function loadNetwork() {
  return Promise.all([
    call("network.status"),
    call("network.hosts", {}),
  ]).then(function (pair) {
    paintNetwork(pair[0]);
    paintNetworkPage(pair[0]);
    const box = document.getElementById("network-hosts");
    if (box) box.value = pair[1].hosts || "";
  });
}

function networkReason() {
  return document.getElementById("network-reason").value.trim() || "Changed from the admin console";
}

document.getElementById("network-airgap").addEventListener("click", function () {
  confirmed("AIRGAP", "Stay air-gapped. Type AIRGAP.", function () {
    return call("network.set", { mode: "airgap", confirm: "AIRGAP", reason: networkReason() });
  }).then(function () { return loadNetwork(); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("network-online").addEventListener("click", function () {
  confirmed("ONLINE", "Go online, allowlist only. A second admin may have to approve leaving air-gap. Type ONLINE.", function () {
    return call("network.set", { mode: "online", confirm: "ONLINE", reason: networkReason() });
  }).then(function () { return loadNetwork(); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("network-window").addEventListener("click", function () {
  const hours = Number(document.getElementById("network-hours").value || "2");
  confirmed("WINDOW", "Open an online window for " + hours + " hours. Type WINDOW.", function () {
    return call("network.set", { mode: "window", confirm: "WINDOW", reason: networkReason(), hours: hours });
  }).then(function () { return loadNetwork(); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("network-close").addEventListener("click", function () {
  confirmed("AIRGAP", "Close the online window and return to air-gapped. Type AIRGAP.", function () {
    return call("network.set", { mode: "airgap", confirm: "AIRGAP", reason: "Close now" });
  }).then(function () { return loadNetwork(); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("network-hosts-save").addEventListener("click", function () {
  confirmed("HOSTS", "Save the extra hostnames. Type HOSTS.", function () {
    return call("network.hosts", { hosts: document.getElementById("network-hosts").value, confirm: "HOSTS" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

document.getElementById("access-invite").addEventListener("click", function () {
  const email = document.getElementById("invite-email").value.trim();
  call("access.invite", { email: email, name: document.getElementById("invite-name").value.trim() }).then(function (result) {
    const node = document.getElementById("invite-result");
    clear(node);
    node.appendChild(el("p", result.note || "Shown once."));
    node.appendChild(el("p", "Password: " + (result.password || "")));
    node.appendChild(el("p", "Authenticator secret: " + (result.totp_secret || "")));
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("access-group").addEventListener("click", function () {
  call("access.group", { name: document.getElementById("group-name").value.trim() }).then(function (result) {
    showStatus(result.note || "Folder ready.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("access-grant").addEventListener("click", function () {
  call("access.grant", {
    group: document.getElementById("grant-group").value.trim(),
    resource: document.getElementById("grant-resource").value,
  }).then(function (result) {
    showStatus(result.note || "Granted.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("snapshot-preview").addEventListener("click", function () {
  call("access.snapshot", { map: document.getElementById("snapshot-json").value }).then(function (result) {
    const node = document.getElementById("snapshot-result");
    clear(node);
    node.appendChild(el("p", (result.note || "Preview.") + " " + (result.people || 0) + " people."));
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("snapshot-apply").addEventListener("click", function () {
  confirmed("APPLY", "Replace managed group membership with this snapshot. Type APPLY.", function () {
    return call("access.snapshot", { map: document.getElementById("snapshot-json").value, apply: true, confirm: "APPLY" });
  }).then(function (result) {
    if (!result) return;
    const node = document.getElementById("snapshot-result");
    clear(node);
    node.appendChild(el("p", result.note || "Applied."));
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

document.getElementById("security-lockdown").addEventListener("click", function () {
  confirmed("LOCKDOWN", "Ordinary chat sign-in stops. The break-glass account still signs in. Type LOCKDOWN.", function () {
    return call("security.lockdown", { confirm: "LOCKDOWN", reason: document.getElementById("security-reason").value.trim() });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("security-breakglass").addEventListener("click", function () {
  confirmed("ROTATE", "The new break-glass password is shown once on this page. Type ROTATE.", function () {
    return call("security.breakglass", { confirm: "ROTATE" });
  }).then(function (result) {
    if (!result) return;
    const node = document.getElementById("security-secret");
    clear(node);
    node.appendChild(el("p", result.note || "Shown once."));
    node.appendChild(el("p", "Password: " + (result.password || "")));
    node.appendChild(el("p", "Authenticator secret: " + (result.totp_secret || "")));
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("security-rotate").addEventListener("click", function () {
  confirmed("ROTATE", "Service secrets change and chat will restart. The new secrets are not shown. Type ROTATE.", function () {
    return call("security.rotate", { confirm: "ROTATE" });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("security-domain-save").addEventListener("click", function () {
  const name = document.getElementById("security-domain").value.trim();
  confirmed("DOMAIN", "Set the hostname to " + name + ". Ports 80 and 443 must stay open. Type DOMAIN.", function () {
    return call("security.domain", { name: name, confirm: "DOMAIN" });
  }).then(function (result) {
    if (!result) return;
    document.getElementById("security-domain-note").textContent = result.note || "";
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("security-advanced").addEventListener("click", function () {
  confirmed("ADVANCED", "Save the advanced security switches. Type ADVANCED.", function () {
    return call("security.advanced", {
      confirm: "ADVANCED",
      skip_firewall: document.getElementById("skip-firewall").checked,
      skip_egress: document.getElementById("skip-egress").checked,
      apply_cis: document.getElementById("apply-cis").checked,
    });
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
function uninstall(purge) {
  const word = purge ? "PURGE" : "UNINSTALL";
  const sentence = purge ? "Remove Wingman and its data. Type PURGE." : "Stop Wingman and keep the data. Type UNINSTALL.";
  confirmed(word, sentence, function () {
    return call("security.uninstall", { purge: purge, confirm: word });
  }).then(function (result) {
    if (!result) return;
    const node = document.getElementById("security-uninstall-note");
    clear(node);
    node.appendChild(el("p", result.note || ""));
  }).catch(function (error) { showStatus(error.message, "bad"); });
}
document.getElementById("security-uninstall").addEventListener("click", function () { uninstall(false); });
document.getElementById("security-purge").addEventListener("click", function () { uninstall(true); });
document.getElementById("settings-advanced").addEventListener("click", function () {
  call("settings.advanced", {
    max_upload_bytes: document.getElementById("max-upload").value.trim(),
    student_id_regex: document.getElementById("student-regex").value.trim(),
  }).then(function () { showStatus("Saved.", "ok"); }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("updates-import").addEventListener("click", function () {
  const path = document.getElementById("import-path").value.trim();
  if (!path) {
    showStatus("Type the path of the image tar on this server.", "bad");
    return;
  }
  confirmed("IMPORT", "Load this image tar. The current image stays in use until the file is loaded.", function () {
    return call("updates.import", { path: path, confirm: "IMPORT" });
  }).then(function (result) {
    if (!result) return;
    showStatus(result.note || "The image file was imported.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("updates-advanced").addEventListener("click", function () {
  call("updates.advanced", { manifest_url: document.getElementById("manifest-url").value.trim() }).then(function () {
    showStatus("Saved.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});
document.getElementById("source-sync").addEventListener("click", function () {
  call("sources.sync", {}).then(function (result) {
    showStatus(result.note || "Checked the sources that were due.", "ok");
  }).catch(function (error) { showStatus(error.message, "bad"); });
});

let logTimer = null;
let logOffset = 0;
let logCursor = "";

function showLog(result) {
  const text = document.getElementById("log-text");
  const state = document.getElementById("log-state");
  text.textContent = result.text || "";
  if (state) {
    state.textContent = result.waiting ? "Waiting for new lines." : "Showing the latest lines.";
  }
  if (typeof result.offset === "number") logOffset = result.offset;
  if (result.cursor) logCursor = result.cursor;
}

function readLogs(follow) {
  return call("logs.tail", {
    service: document.getElementById("log-service").value,
    q: document.getElementById("log-query").value.trim(),
    offset: follow ? logOffset : 0,
    cursor: follow ? logCursor : "",
  }).then(function (result) {
    if (result && result.cursor) logCursor = result.cursor;
    if (follow && result.text) {
      const text = document.getElementById("log-text");
      text.textContent = (text.textContent ? text.textContent + "\n" : "") + result.text;
      if (typeof result.offset === "number") logOffset = result.offset;
      const state = document.getElementById("log-state");
      if (state) state.textContent = result.waiting ? "Waiting for new lines." : "Following.";
      return result;
    }
    showLog(result);
    return result;
  }).catch(function (error) {
    const state = document.getElementById("log-state");
    if (state) state.textContent = error.message;
    showStatus(error.message, "bad");
  });
}

document.getElementById("logs-tail").addEventListener("click", function () {
  if (logTimer) { clearInterval(logTimer); logTimer = null; }
  logOffset = 0;
  logCursor = "";
  readLogs(false);
});
document.getElementById("logs-follow").addEventListener("click", function () {
  if (logTimer) clearInterval(logTimer);
  logOffset = 0;
  logCursor = "";
  readLogs(false).then(function () {
    logTimer = setInterval(function () { readLogs(true); }, 2000);
    const state = document.getElementById("log-state");
    if (state) state.textContent = "Following.";
  });
});
document.getElementById("logs-pause").addEventListener("click", function () {
  if (logTimer) { clearInterval(logTimer); logTimer = null; }
  const state = document.getElementById("log-state");
  if (state) state.textContent = "Paused.";
});
document.getElementById("logs-download").addEventListener("click", function () {
  const blob = new Blob([document.getElementById("log-text").textContent || ""], { type: "text/plain" });
  const link = el("a");
  link.href = URL.createObjectURL(blob);
  link.download = (document.getElementById("log-service").value || "log") + ".log";
  link.click();
});

fetch("/admin/api/branding").then(function (response) { return response.json(); }).then(function (payload) {
  if (payload && payload.result) applyBrand(payload.result);
}).catch(function () {});

fetch("/admin/api/help").then(function (response) { return response.json(); }).then(function (payload) {
  (payload.result || []).forEach(function (row) { HELP.set(row.id, row); });
  mountHelp();
  return api("/admin/api/me");
}).then(function (me) {
  showApp(me.upn, me.groups);
}).catch(function () {
  showLogin();
});
