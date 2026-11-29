"use strict";

const start = document.querySelector("[data-workspace-start]");
const workspace = document.body.dataset.workspaceOrigin || start?.dataset.workspaceStart;

function tellStudio(type, data = {}) {
  if (workspace && parent !== window) parent.postMessage({ type, ...data }, workspace);
}

async function openWorkspace() {
  const params = new URLSearchParams(location.hash.slice(1));
  history.replaceState(history.state, "", location.pathname);
  if (start.hasAttribute("data-expired")) {
    tellStudio("cleaner-expired");
    return;
  }
  try {
    const response = await fetch(location.pathname, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Cleaner-Workspace": "1" },
      body: JSON.stringify({ grant: params.get("grant") || "", chat: params.get("chat") || "" }),
    });
    if (!response.ok) throw new Error();
    const { target } = await response.json();
    location.replace(target);
  } catch {
    start.textContent = uiText("Не удалось войти в Cleaner через Студию.");
    tellStudio("cleaner-unavailable");
  }
}

if (start) {
  openWorkspace();
} else if (workspace && parent !== window) {
  const id = document.body.dataset.workspaceChat;
  tellStudio("cleaner-ready", { id });
  let reported = 0;
  const activity = (event) => {
    if (!event.isTrusted || Date.now() - reported < 1000) return;
    reported = Date.now();
    tellStudio("cleaner-activity");
  };
  for (const name of ["pointerdown", "keydown", "input", "wheel"]) {
    document.addEventListener(name, activity, { passive: true, capture: true });
  }
}
