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
  document.getElementById("copilot-status").textContent = text || "";
}

async function api(method, path, body) {
  const response = await fetch(path || "/api/localdesk/copilot", {
    method: method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.detail || "That action did not complete.");
  return payload;
}

function fileLink(href, label) {
  const link = el("a", label, "file-link");
  link.href = href;
  link.download = "";
  return link;
}

function remember(result, label) {
  const list = document.getElementById("copilot-files");
  const row = el("p");
  row.appendChild(fileLink(result.download, label || result.name || "Download"));
  if (result.chart) {
    row.appendChild(document.createTextNode(" "));
    row.appendChild(fileLink(result.chart, "Chart"));
  }
  list.prepend(row);
}

function section(id, on) {
  const node = document.getElementById(id);
  if (node) node.hidden = !on;
}

let recorder = null;
let recorded = null;

document.getElementById("meeting-record").addEventListener("click", function () {
  if (!navigator.mediaDevices || !window.MediaRecorder) {
    showStatus("This browser cannot record here. Upload a file instead.");
    return;
  }
  navigator.mediaDevices.getUserMedia({ audio: true }).then(function (stream) {
    recorded = [];
    recorder = new MediaRecorder(stream);
    recorder.addEventListener("dataavailable", function (event) {
      if (event.data && event.data.size) recorded.push(event.data);
    });
    recorder.addEventListener("stop", function () {
      stream.getTracks().forEach(function (track) { track.stop(); });
      const blob = new Blob(recorded, { type: recorder.mimeType || "audio/webm" });
      const file = new File([blob], "recording.webm", { type: blob.type });
      const input = document.getElementById("meeting-file");
      const transfer = new DataTransfer();
      transfer.items.add(file);
      input.files = transfer.files;
      showStatus("Recording is ready to save. It stays on this server.");
    });
    recorder.start();
    document.getElementById("meeting-stop").hidden = false;
    showStatus("Recording.");
  }).catch(function () {
    showStatus("The microphone was not available. Upload a file instead.");
  });
});

document.getElementById("meeting-stop").addEventListener("click", function () {
  if (recorder && recorder.state === "recording") recorder.stop();
  document.getElementById("meeting-stop").hidden = true;
});

function fileBase64(file) {
  return new Promise(function (resolve, reject) {
    const reader = new FileReader();
    reader.onload = function () {
      const text = String(reader.result || "");
      resolve(text.indexOf(",") >= 0 ? text.split(",").slice(1).join(",") : "");
    };
    reader.onerror = function () { reject(new Error("That file could not be read.")); };
    reader.readAsDataURL(file);
  });
}

document.getElementById("office-form").addEventListener("submit", function (event) {
  event.preventDefault();
  const sources = document.getElementById("office-sources").value.split("\n").map(function (line) {
    return line.trim();
  }).filter(Boolean);
  api("POST", "/api/localdesk/copilot", {
    action: "office",
    kind: document.getElementById("office-kind").value,
    title: document.getElementById("office-title").value,
    body: document.getElementById("office-body").value,
    source_ids: sources,
  }).then(function (result) {
    remember(result, result.name);
    const skipped = (result.skipped || []).length;
    showStatus("File ready. " + (skipped ? skipped + " documents were left out because you cannot see them." : "Included documents were ones you can see."));
  }).catch(function (error) { showStatus(error.message); });
});

document.getElementById("meeting-form").addEventListener("submit", function (event) {
  event.preventDefault();
  const file = document.getElementById("meeting-file").files[0];
  if (!file) {
    showStatus("Choose or record an audio or video file.");
    return;
  }
  fileBase64(file).then(function (content) {
    return api("POST", "/api/localdesk/copilot", {
      action: "meeting",
      name: file.name,
      content_b64: content,
      transcript: document.getElementById("meeting-transcript").value,
    });
  }).then(function (result) {
    remember(result, "Recording");
    const box = document.getElementById("meeting-result");
    clear(box);
    box.appendChild(el("p", result.speed_estimate, "note"));
    box.appendChild(el("p", result.diarization_reason, "note"));
    box.appendChild(el("p", result.weights, "note"));
    if (result.summary) box.appendChild(el("p", result.summary));
    (result.decisions || []).forEach(function (line) { box.appendChild(el("p", "Decision: " + line)); });
    (result.actions || []).forEach(function (item) {
      box.appendChild(el("p", "Action: " + item.owner + " — " + item.task));
    });
    showStatus("Recording saved on this server.");
  }).catch(function (error) { showStatus(error.message); });
});

document.getElementById("mail-form").addEventListener("submit", function (event) {
  event.preventDefault();
  const action = document.getElementById("mail-action").value;
  const text = document.getElementById("mail-body").value;
  const body = { action: "mail", mail_action: action };
  if (action === "summarize") {
    body.messages = text.split("\n").map(function (line) { return line.trim(); }).filter(Boolean).map(function (subject) {
      return { subject: subject };
    });
  } else if (action === "draft") {
    body.draft = { subject: document.getElementById("mail-subject").value, body: text };
  } else {
    body.events = [];
  }
  api("POST", "/api/localdesk/copilot", body).then(function (result) {
    const node = document.getElementById("mail-result");
    if (result.summary) node.textContent = result.summary;
    else if (result.note) node.textContent = result.note;
    else node.textContent = (result.slots || []).map(function (slot) { return slot.start; }).join(", ") || "No open time in the next working week.";
    showStatus("Prepared. Nothing was sent.");
  }).catch(function (error) { showStatus(error.message); });
});

document.getElementById("analysis-form").addEventListener("submit", function (event) {
  event.preventDefault();
  const file = document.getElementById("analysis-file").files[0];
  if (!file) return;
  fileBase64(file).then(function (content) {
    return api("POST", "/api/localdesk/copilot", {
      action: "analysis",
      name: file.name,
      content_b64: content,
      question: document.getElementById("analysis-question").value,
      show_code: document.getElementById("analysis-code").checked,
    });
  }).then(function (result) {
    document.getElementById("analysis-answer").textContent = result.answer || "";
    const code = document.getElementById("analysis-code-view");
    code.hidden = !result.code;
    code.textContent = result.code || "";
    remember(result, "Result");
    showStatus(result.runner || "Answer ready.");
  }).catch(function (error) { showStatus(error.message); });
});

api("GET").then(function (status) {
  const features = status.features || {};
  section("office-section", features.office);
  section("meeting-section", features.meetings);
  section("mail-section", features.mail);
  section("analysis-section", features.analysis);
  document.getElementById("meeting-estimate").textContent = status.speed_estimate || "";
  const enabled = Object.keys(features).filter(function (name) { return features[name]; });
  showStatus(enabled.length ? "Enabled for you: " + enabled.join(", ") + "." : "Nothing is enabled for your groups yet.");
}).catch(function (error) { showStatus(error.message); });
