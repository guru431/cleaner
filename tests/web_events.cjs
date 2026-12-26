"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

class Element {
  constructor() {
    this.dataset = {};
    this.listeners = {};
    this.classList = { remove() {} };
    this.messages = [];
  }
  addEventListener(name, fn) { (this.listeners[name] ??= []).push(fn); }
  dispatchEvent(event) { for (const fn of this.listeners[event.type] || []) fn(event); }
  append() {}
  setAttribute() {}
  after(message) { this.messages.push(message); }
  querySelector() { return new Element(); }
  closest(selector) { return selector === "form" ? this.form : null; }
}

function load({ manualCopy, manualSource, selection, fetch, messages, panes = [], tabs = [], storage = new Map(),
  history = { state: {}, replaceState(state) { this.state = state; } } } = {}) {
  const fields = [new Element(), new Element()];
  for (const field of fields) {
    field.form = new Element();
    field.files = [];
    // Upload-preview behavior has its own coverage; record the event here.
    field.dispatchEvent = () => { field.changes = (field.changes || 0) + 1; };
  }
  const stream = new Element();
  stream.dataset.stream = "/events";
  const find = new Element();
  const found = new Element();
  const rows = [
    { cells: [{ textContent: "short" }, { textContent: "row" }] },
    { cells: [{ textContent: "<TERM_1>" }, {}, { textContent: "needle" }] },
  ];
  const doc = new Element();
  doc.body = new Element();
  if (messages) doc.body.dataset.messages = JSON.stringify(messages);
  doc.documentElement = new Element();
  doc.createElement = () => new Element();
  doc.getElementById = (id) => id === "manual-text" ? manualSource : null;
  doc.getSelection = () => selection;
  doc.querySelector = (selector) => ({
    "[data-entities-found]": found, "[data-manual-receipt]": manualCopy,
  })[selector] || null;
  doc.querySelectorAll = (selector) => ({
    "[data-upload-batch]": fields, "[data-stream]": [stream],
    "#entities-find": [find], "#entities-table tbody tr": rows,
    "pre.text[id]": panes, "[data-tabs]": tabs,
  })[selector] || [];
  class Source extends Element {
    static CLOSED = 2;
    constructor() { super(); Source.current = this; this.readyState = 0; }
    close() { this.closed = true; }
  }
  class Transfer {
    constructor() { this.files = []; this.items = { add: (file) => this.files.push(file) }; }
  }
  class File {
    constructor(parts, name, options) { this.name = name; this.type = options.type; }
  }
  const window = new Element();
  window.location = { pathname: "/review", reload() {} };
  const context = {
    document: doc, window, EventSource: Source, DataTransfer: Transfer, File, history,
    sessionStorage: { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) },
    URLSearchParams, fetch,
    Event: class { constructor(type) { this.type = type; } },
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../cleaner/web/static/app.js"), "utf8"), context);
  return { fields, stream, source: Source.current, find, found, rows, doc, refresh: context.refresh };
}

const page = load();
assert.equal(page.doc.listeners.paste.length, 1);
const paste = (target) => {
  let prevented = false;
  page.doc.dispatchEvent({ type: "paste", target, clipboardData: {
    types: ["Files"], files: [{ type: "image/png" }],
  }, preventDefault() { prevented = true; } });
  return prevented;
};
assert.equal(paste(page.fields[1]), true);
assert.equal(page.fields[0].files.length, 0);
assert.equal(page.fields[1].files.length, 1);
assert.equal(page.fields[1].changes, 1);
assert.equal(paste(new Element()), false);

page.source.onerror();
page.source.onerror();
assert.equal(page.source.closed, undefined);
page.source.onerror();
assert.equal(page.source.closed, true);
assert.equal(page.stream.messages.length, 1);
const permanent = load();
permanent.source.readyState = 2;
permanent.source.onerror();
assert.equal(permanent.source.closed, true);
const expired = load();
expired.source.dispatchEvent({ type: "timeout" });
assert.equal(expired.source.closed, true);
assert.equal(expired.stream.messages.length, 1);
for (const data of ["{", "null", '{"text":42}']) {
  const damaged = load();
  damaged.source.onmessage({ data: '{"text":"partial"}' });
  damaged.source.onmessage({ data });
  assert.equal(damaged.source.closed, true);
  assert.equal(damaged.stream.textContent, "partial");
  assert.equal(damaged.stream.messages.length, 1);
}

const manualCopy = new Element();
manualCopy.dataset = { copy: "manual-text", manualCopied: "/chats/chat/manual/copied", manualCsrf: "csrf", manualReceipt: "sealed" };
const manualSource = new Element();
manualSource.textContent = "Cleaned dialogue";
manualSource.contains = () => true;
const calls = [];
const manualPage = load({ manualCopy, manualSource, selection: { toString: () => "Cleaned dialogue" },
  fetch: async (url, options) => { calls.push([url, options.method, options.body.toString()]); return { ok: true }; } });
manualPage.doc.dispatchEvent({ type: "copy" });
assert.deepEqual(calls, [["/chats/chat/manual/copied", "POST", "csrf=csrf&receipt=sealed"]]);

const history = { state: { unrelated: true }, replaceState(state) { this.state = state; } };
load({ history, panes: [{ id: "original", scrollTop: 140 }, { id: "cleaned", scrollTop: 280 }] }).refresh();
const reloadedPanes = [{ id: "original", scrollTop: 0 }, { id: "cleaned", scrollTop: 0 }];
load({ history, panes: reloadedPanes });
assert.deepEqual(reloadedPanes.map((pane) => pane.scrollTop), [140, 280]);
assert.equal(history.state.panes, undefined);
assert.equal(history.state.unrelated, true);

function tabGroup(names) {
  const buttons = names.map((name) => {
    const button = new Element();
    const attributes = new Map();
    button.dataset.tab = name;
    button.setAttribute = (key, value) => attributes.set(key, value);
    button.getAttribute = (key) => attributes.get(key);
    return button;
  });
  const container = new Element();
  container.dataset.tabsRemember = "";
  container.querySelectorAll = (selector) => selector === "[data-tab]" ? buttons : [];
  return { buttons, container };
}

const storage = new Map();
const groups = [tabGroup(["paste", "file"]), tabGroup(["details", "risk"])];
load({ tabs: groups.map((group) => group.container), storage });
groups.forEach((group) => group.buttons[1].dispatchEvent({ type: "click" }));
assert.deepEqual([...storage], [["tabs:0:/review", "file"], ["tabs:1:/review", "risk"]]);
const reloadedGroups = [tabGroup(["paste", "file"]), tabGroup(["details", "risk"])];
load({ tabs: reloadedGroups.map((group) => group.container), storage });
reloadedGroups.forEach((group) => assert.equal(group.buttons[1].getAttribute("aria-selected"), "true"));
const single = tabGroup(["paste", "file"]);
load({ tabs: [single.container], storage: new Map([["tab:/review", "file"]]) });
assert.equal(single.buttons[1].getAttribute("aria-selected"), "true");

console.log("Browser event regressions passed");
