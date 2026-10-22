function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function showStatus(text) {
  document.getElementById("skill-status").textContent = text || "";
}

async function api(body) {
  const response = await fetch("/api/wingman/skills", {
    method: body ? "POST" : "GET",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.detail || "That skill action did not complete.");
  return payload;
}

function render(payload) {
  const list = document.getElementById("skill-list");
  clear(list);
  const rows = payload.skills || [];
  if (!rows.length) {
    list.appendChild(el("p", "You have no skills yet.", "note"));
    return;
  }
  rows.forEach(function (skill) {
    const card = el("div", null, "card");
    card.appendChild(el("p", skill.title + " (" + skill.status + ")"));
    card.appendChild(el("p", skill.id, "note"));
    const where = skill.scope === "org" ? "whole organization" : (skill.group || "only you");
    card.appendChild(el("p", "Visible to: " + where + ". Version " + skill.version + ". Used " + (skill.usage || 0) + " times.", "note"));
    if (skill.skillspector && (skill.skillspector.score != null || skill.skillspector.recommendation)) {
      const score = skill.skillspector.score == null ? "not scored" : String(skill.skillspector.score);
      card.appendChild(el("p", "Risk score " + score + " of 100. " + (skill.skillspector.recommendation || ""), "note"));
    }
    (skill.findings || []).forEach(function (row) {
      card.appendChild(el("p", row.detail || "", "note"));
    });
    const use = el("button", "Use this skill");
    use.type = "button";
    use.addEventListener("click", function () {
      api({ action: "use", id: skill.id }).then(function (result) {
        showStatus(result.grants && result.grants.length ? "This skill changed access." : "The instruction is ready. It did not add any access.");
        return load();
      }).catch(function (error) { showStatus(error.message); });
    });
    card.appendChild(use);
    list.appendChild(card);
  });
}

function load() {
  return api(null).then(render).catch(function (error) { showStatus(error.message); });
}

document.getElementById("skill-form").addEventListener("submit", function (event) {
  event.preventDefault();
  api({
    title: document.getElementById("skill-title").value,
    body: document.getElementById("skill-body").value,
    tools: document.getElementById("skill-tools").checked,
    code: document.getElementById("skill-code").checked,
    web: document.getElementById("skill-web").checked,
    connectors: document.getElementById("skill-connectors").checked,
  }).then(function (result) {
    showStatus("Saved " + result.id + ". It is visible only to you until you submit it.");
    document.getElementById("share-id").value = result.id;
    return load();
  }).catch(function (error) { showStatus(error.message); });
});

document.getElementById("share-form").addEventListener("submit", function (event) {
  event.preventDefault();
  api({
    action: "submit",
    id: document.getElementById("share-id").value.trim(),
    scope: document.getElementById("share-scope").value,
    group: document.getElementById("share-group").value.trim(),
  }).then(function () {
    showStatus("Submitted. An approver has a notice, and the skill is not shared until they approve it.");
    return load();
  }).catch(function (error) { showStatus(error.message); });
});

load();
