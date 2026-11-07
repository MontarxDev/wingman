import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../share/wizard/index.html", import.meta.url), "utf8");

class NodeList {
  constructor(items) { this.items = items; }
  forEach(fn) { this.items.forEach(fn); }
  [Symbol.iterator]() { return this.items[Symbol.iterator](); }
  get length() { return this.items.length; }
}

class ClassList {
  constructor(el) { this.el = el; }
  _set() { return new Set((this.el.className || "").split(/\s+/).filter(Boolean)); }
  contains(name) { return this._set().has(name); }
  add(name) {
    const names = this._set();
    names.add(name);
    this.el.className = [...names].join(" ");
  }
}

class El {
  constructor(tag) {
    this.tagName = String(tag || "").toUpperCase();
    this.id = "";
    this.className = "";
    this.classList = new ClassList(this);
    this.hidden = false;
    this.value = "";
    this.checked = false;
    this.children = [];
    this.parentElement = null;
    this.dataset = {};
    this.style = {};
    this.attributes = {};
  }
  get childNodes() { return this.children; }
  get firstChild() { return this.children[0] || null; }
  get parentNode() { return this.parentElement; }
  set textContent(value) { this._text = String(value); }
  get textContent() { return this._text || ""; }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
    if (name === "id") this.id = String(value);
    if (name === "class") this.className = String(value);
    if (name === "value") this.value = String(value);
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[key] = String(value);
    }
  }
  getAttribute(name) { return this.attributes[name] ?? null; }
  contains(node) {
    let current = node;
    while (current) {
      if (current === this) return true;
      current = current.parentElement;
    }
    return false;
  }
  append(...nodes) { nodes.forEach((node) => this.appendChild(node)); }
  appendChild(node) {
    if (node.parentElement) node.parentElement.children = node.parentElement.children.filter((item) => item !== node);
    node.parentElement = this;
    this.children.push(node);
    return node;
  }
  insertBefore(node, before) {
    if (node.parentElement) node.parentElement.children = node.parentElement.children.filter((item) => item !== node);
    node.parentElement = this;
    const index = before ? this.children.indexOf(before) : this.children.length;
    this.children.splice(index < 0 ? this.children.length : index, 0, node);
    return node;
  }
  addEventListener() {}
  focus() {}
  removeAttribute(name) {
    delete this.attributes[name];
    if (name === "id") this.id = "";
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
      delete this.dataset[key];
    }
  }
  replaceChildren(...nodes) {
    this.children = [];
    nodes.forEach((node) => this.appendChild(node));
  }
  matches(selector) { return matches(this, selector); }
  closest(selector) {
    let node = this;
    while (node) {
      if (matches(node, selector)) return node;
      node = node.parentElement;
    }
    return null;
  }
  querySelector(selector) { return queryAll(this, selector)[0] || null; }
  querySelectorAll(selector) { return new NodeList(queryAll(this, selector)); }
}

function matches(node, selector) {
  return selector.split(",").some((part) => matchesOne(node, part.trim()));
}

function matchesOne(node, selector) {
  if (!selector) return false;
  if (selector.startsWith("#")) return node.id === selector.slice(1);
  if (selector.startsWith("[") && selector.endsWith("]")) {
    const body = selector.slice(1, -1);
    if (body.startsWith("data-")) {
      const key = body.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      return Object.prototype.hasOwnProperty.call(node.dataset, key);
    }
    return false;
  }
  const attr = selector.match(/^(\w+)?(\[([^\]]+)\])?(\.([\w-]+))?$/);
  if (!attr) return false;
  const tag = attr[1];
  const spec = attr[3];
  const cls = attr[5];
  if (tag && node.tagName !== tag.toUpperCase()) return false;
  if (cls && !node.classList.contains(cls)) return false;
  if (spec) {
    const [name, raw] = spec.split("=");
    const value = raw ? raw.replace(/^["']|["']$/g, "") : null;
    if (name === "name" && node.getAttribute("name") !== value) return false;
    if (name === "id" && node.id !== value) return false;
    if (value === null && !node.getAttribute(name)) return false;
  }
  if (selector.endsWith(":checked") && !node.checked) return false;
  return true;
}

function queryAll(root, selector) {
  const found = [];
  const wantChecked = selector.includes(":checked");
  const plain = selector.replace(":checked", "");
  function walk(node) {
    for (const child of node.children || []) {
      if (matches(child, plain) && (!wantChecked || child.checked)) found.push(child);
      walk(child);
    }
  }
  if (selector.startsWith(":scope > ")) {
    const rest = selector.slice(":scope > ".length);
    return (root.children || []).filter((child) => matches(child, rest));
  }
  walk(root);
  return found;
}

const root = new El("document");
const stack = [root];
const token = /<!--[\s\S]*?-->|<\/?([A-Za-z0-9]+)([^>]*)>/g;
let match;
while ((match = token.exec(html)) !== null) {
  const full = match[0];
  if (full.startsWith("<!--") || full.startsWith("<!") || full.startsWith("<?")) continue;
  const closing = full.startsWith("</");
  const name = match[1].toLowerCase();
  if (["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"].includes(name) && !closing) {
    const el = element(name, match[2] || "");
    stack[stack.length - 1].appendChild(el);
    continue;
  }
  if (closing) {
    if (stack.length > 1 && stack[stack.length - 1].tagName === name.toUpperCase()) stack.pop();
    continue;
  }
  const el = element(name, match[2] || "");
  stack[stack.length - 1].appendChild(el);
  if (!full.endsWith("/>")) stack.push(el);
}

function element(name, raw) {
  const el = new El(name);
  const attr = /([:@A-Za-z0-9_-]+)(?:\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  let found;
  while ((found = attr.exec(raw)) !== null) {
    const key = found[1];
    const value = found[3] ?? found[4] ?? found[5] ?? "";
    if (key === "id") el.id = value;
    else if (key === "class") el.className = value;
    else if (key === "value") el.value = value;
    else el.setAttribute(key, value);
    if (key === "checked") el.checked = true;
  }
  return el;
}

const byId = new Map();
function indexIds(node) {
  if (node.id) byId.set(node.id, node);
  for (const child of node.children) indexIds(child);
}
indexIds(root);

const document = {
  getElementById(id) { return byId.get(id) || stub(id); },
  querySelector(selector) { return root.querySelector(selector); },
  querySelectorAll(selector) { return root.querySelectorAll(selector); },
  createElement(tag) { return new El(tag); },
};
function stub(id) {
  const el = new El("div");
  el.id = id;
  byId.set(id, el);
  return el;
}

globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ hardware: {}, topics: [], answers: {} }) });
const script = html.split("<script>")[1].split("</script>")[0];
const runner = new Function("document", "window", `${script}\nreturn window.wingmanScreens;`);
const window = {};
const screens = runner(document, window);
["step-hardware", "step-preset", "step-memory", "step-storage", "step-org", "step-branding", "step-auth", "step-groups", "step-m365", "step-addons", "step-security"].forEach((id) => window.wingmanPaneize(id));
const org = document.getElementById("org-name");
const email = document.getElementById("admin-email");
const groups = document.getElementById("groups");
const users = document.getElementById("users");
const model = document.getElementById("model");
if (org) org.value = "Library";
if (email) email.value = "admin@example.edu";
if (groups) groups.value = "staff";
if (users) users.value = "4";
if (model) model.value = model.value || "qwen2.5:0.5b";

const list = screens();
const welcome = list[0];
const review = list[list.length - 1];
const settings = list.slice(1, -1);
const blank = settings.filter((node) => !node.querySelector("input, select, textarea"));
const walked = [];
if (welcome && review) {
  window.wingmanGo(0);
  for (let step = 0; step < list.length; step += 1) {
    window.wingmanGo(step);
    const current = list[window.wingmanIndex()];
    walked.push(current && (current.id || current.dataset.setting || current.tagName));
    if (window.wingmanIndex() !== step) break;
  }
  window.wingmanGo(list.length);
}
const install = review && review.querySelector("#install");
const stepLabel = (document.getElementById("step-list").children[0] || {}).textContent || "";
window.wingmanGo(1);
const settingLabel = (document.getElementById("step-list").children[0] || {}).textContent || "";
const settingCount = String(settings.length);
if (!welcome || welcome.id !== "step-welcome" || !review || review.id !== "step-review" || !install || blank.length || walked.length !== list.length || window.wingmanIndex() !== 1 || stepLabel !== "Review" || settingLabel !== "Setting 1 of " + settingCount) {
  console.error(JSON.stringify({
    count: list.length,
    first: welcome && welcome.id,
    last: review && review.id,
    install: Boolean(install),
    blank: blank.map((node) => node.id || node.dataset.setting || node.tagName),
    walked,
    index: window.wingmanIndex && window.wingmanIndex(),
    stepLabel,
    settingLabel,
  }));
  process.exit(1);
}
console.log(JSON.stringify({ count: list.length, first: "step-welcome", last: "step-review" }));
