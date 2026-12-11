"use strict";

const start = document.querySelector("[data-workspace-start]");
const workspace = document.body.dataset.workspaceOrigin || start?.dataset.workspaceStart;

function tellStudio(type, data = {}) {
  if (workspace && parent !== window) parent.postMessage({ type, ...data }, workspace);
}

async function downloadText(link) {
  try {
    const response = await requestPage(link.href, { redirect: "error" });
    const filename = response.headers.get("Content-Disposition")?.match(/filename="(cleaned-[0-9]+\.txt)"/)?.[1];
    if (!response.ok || !filename) throw new Error();
    const url = URL.createObjectURL(await response.blob());
    const download = document.createElement("a");
    download.href = url;
    download.download = filename;
    download.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    copyState(link, uiText("Не удалось скачать текст"), "failed", 5000);
  }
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
  document.addEventListener("click", (event) => {
    const link = event.target.closest("a[download]");
    if (!link || event.defaultPrevented || link.origin !== location.origin ||
        !new URL(link.href).searchParams.has("workspace_download")) return;
    event.preventDefault();
    downloadText(link);
  });
}
