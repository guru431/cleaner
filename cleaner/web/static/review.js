"use strict";

document.addEventListener("click", (event) => {
  if (!event.target.closest("[data-copy]")) {
    if (!event.target.closest("[data-review-tools], #why")) select(event.target.closest("mark"));
  }
});

let selectedText = "";
document.querySelector("[data-use-selection]")?.addEventListener("click", (event) => {
  const field = document.getElementById("mask-value");
  field.value = selectedText;
  delete field.dataset.fromSelection;
  event.currentTarget.hidden = true;
  field.focus();
});
document.addEventListener("selectionchange", () => {
  const panel = document.getElementById("original");
  const field = document.getElementById("mask-value");
  const selection = document.getSelection();
  if (!panel || !field || !selection || selection.isCollapsed) return;
  if (!panel.contains(selection.anchorNode) || !panel.contains(selection.focusNode)) return;
  // Значение, а не позиции: браузер отдаёт переводы строк как LF, сервер ищет значение в оригинале сам.
  selectedText = selection.toString().trim();
  if (!selectedText) return;
  const insert = document.querySelector("[data-use-selection]");
  if (field.value && !("fromSelection" in field.dataset)) {
    if (insert) insert.hidden = false;
    return;
  }
  if (insert) insert.hidden = true;
  field.value = selectedText;
  // Выделение (например, чтобы скопировать) — не начатый ввод: editing() его не считает, пока поле не правили руками.
  field.dataset.fromSelection = "";
});
document.getElementById("mask-value")?.addEventListener("input", (event) => { delete event.target.dataset.fromSelection; });

// Панели текста — туда же, один раз.
(() => {
  const { panes, ...rest } = history.state || {};
  if (!panes) return;
  Object.entries(panes).forEach(([id, top]) => {
    const pane = document.getElementById(id);
    if (pane) pane.scrollTop = top;
  });
  history.replaceState(rest, "");
})();

// Рабочее место проверки (review.html): выбор замены (щелчок, кнопки, N / P, Enter — пара в соседней панели, Esc —
// снять выбор), легенда-фильтр, поиск по обеим панелям, синхронная прокрутка, карточка «Почему скрыто», фильтры
// таблицы фрагментов. Всё — на странице, без запросов; в карточку копируется готовая запись из <template id="why-data">.
const reviewPanes = ["original", "sanitized"].map((id) => document.getElementById(id)).filter(Boolean);
const whyBody = document.querySelector("#why [data-why-body]");
const whyEmpty = whyBody ? [...whyBody.childNodes].map((node) => node.cloneNode(true)) : [];
let picked = null;                      // выбранная замена: от неё считают N / P и Enter
let lastPane = reviewPanes[0];

const paneOf = (node) => reviewPanes.find((pane) => pane.contains(node));

// Видимая часть панели: прокручивается сама панель, а не страница.
function reveal(pane, rect) {
  const box = pane.getBoundingClientRect();
  if (rect.top < box.top || rect.bottom > box.bottom) pane.scrollTop += rect.top - box.top - pane.clientHeight / 3;
}

// Замены панели, по которым ходят N / P: при включённой легенде — только отобранные ею.
function marksOf(pane) {
  const marks = [...pane.querySelectorAll("mark")];
  return pane.classList.contains("only") ? marks.filter((mark) => mark.classList.contains("pick")) : marks;
}

function showWhy(mark) {
  if (!whyBody) return;
  const place = document.querySelector("#why [data-why-place]");
  const key = mark && (mark.dataset.occurrence || ["leak", "opened", "blocked"].find((name) => mark.classList.contains(name)));
  const entry = key && document.getElementById("why-data").content.querySelector(`[data-why="${CSS.escape(key)}"]`);
  const pane = mark && paneOf(mark);
  const typeLabel = document.querySelector("[data-selected-type]");
  if (typeLabel) {
    typeLabel.hidden = !entry || !pane;
    typeLabel.textContent = entry && pane
      ? uiText("Тип: {type}", { type: entry.dataset.typeName || entry.querySelector("p")?.textContent.trim() || mark.title }) : "";
  }
  if (!entry || !pane) {
    whyBody.replaceChildren(...whyEmpty.map((node) => node.cloneNode(true)));
    place.textContent = "";
    return;
  }
  whyBody.replaceChildren(entry.cloneNode(true));
  const marks = [...pane.querySelectorAll("mark")];
  place.textContent = uiText("{pane}: {index} из {count}", {
    pane: pane.getAttribute("aria-label"), index: marks.indexOf(mark) + 1, count: marks.length,
  });
}

// Выбор замены: у сущности подсвечивается пара во всех панелях (FR-6.1); в панелях проверки выбираются и метки без
// сущности (утечка, открытое значение). focus — для клавиатуры и кнопок: фокус на метке, панель докручивается до неё.
function select(mark, focus = false) {
  document.querySelectorAll("mark.active").forEach((active) => active.classList.remove("active"));
  picked = mark && (mark.dataset.entity || paneOf(mark)) ? mark : null;
  if (picked && picked.dataset.entity) {
    document.querySelectorAll(`mark[data-entity="${CSS.escape(picked.dataset.entity)}"]`).forEach((pair) => pair.classList.add("active"));
  } else if (picked) picked.classList.add("active");
  showWhy(picked);
  if (picked && focus) {
    showReviewPane(paneOf(picked));
    picked.tabIndex = -1;
    picked.focus({ preventScroll: true });
    reveal(paneOf(picked), picked.getBoundingClientRect());
  }
}

function showOccurrence() {
  if (!document.getElementById("original")) return;
  if (location.hash === "#split") {
    const split = document.getElementById("split");
    if (split) { split.open = true; split.scrollIntoView({block: "center"}); }
  }
  if (!location.hash.startsWith("#occurrence-")) return;
  const mark = document.querySelector('#original [data-occurrence="' + CSS.escape(location.hash.slice(12)) + '"]');
  if (mark) {
    select(mark, true);
    mark.scrollIntoView({block: "center"});
  }
}
window.addEventListener("hashchange", showOccurrence);
window.addEventListener("load", showOccurrence);
// Compare the two already displayed sanitized versions only on demand. A short common
function step(direction) {
  const pane = (picked && paneOf(picked)) || lastPane;
  const marks = pane ? marksOf(pane) : [];
  if (!marks.length) return;
  const at = marks.indexOf(picked);
  let next;
  if (at >= 0) next = (at + direction + marks.length) % marks.length;
  else {
    // Выбранная скрыта легендой (или выбора нет) — ближайшая отобранная по направлению.
    const after = picked ? marks.findIndex((mark) => picked.compareDocumentPosition(mark) & Node.DOCUMENT_POSITION_FOLLOWING) : -1;
    next = direction > 0 ? Math.max(after, 0) : (after > 0 ? after : marks.length) - 1;
  }
  select(marks[next], true);
}

// Пара выбранной замены в соседней панели: то же по счёту вхождение той же сущности (порядок замен в панелях общий).
function pair() {
  const pane = picked && picked.dataset.entity && paneOf(picked);
  const other = pane && reviewPanes.find((candidate) => candidate !== pane);
  if (!other) return;
  const twin = other.querySelector(`mark[data-occurrence="${CSS.escape(picked.dataset.occurrence)}"]`);
  if (twin) select(twin, true);
}

const reviewCompare = document.querySelector("[data-review-compare]");
const reviewSwitches = [...document.querySelectorAll("[data-review-pane]")];
const reviewControls = document.querySelector(".review-controls");
if (reviewControls) {
  const narrow = matchMedia("(max-width: 640px)");
  const sizeControls = () => { reviewControls.open = !narrow.matches; };
  sizeControls();
  narrow.addEventListener("change", sizeControls);
}
function showReviewPane(pane) {
  if (!reviewCompare || !pane) return;
  reviewCompare.dataset.visiblePane = pane.id;
  lastPane = pane;
  reviewSwitches.forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.reviewPane === pane.id));
  });
}
reviewSwitches.forEach((button) => button.addEventListener("click", () => {
  const pane = document.getElementById(button.dataset.reviewPane);
  const previous = document.getElementById(reviewCompare.dataset.visiblePane);
  if (pane === previous) return;
  const ratio = previous.scrollTop / Math.max(1, previous.scrollHeight - previous.clientHeight);
  showReviewPane(pane);
  if (picked && paneOf(picked) !== pane && picked.dataset.occurrence) {
    const twin = pane.querySelector(`mark[data-occurrence="${CSS.escape(picked.dataset.occurrence)}"]`);
    if (twin) {
      select(twin);
      reveal(pane, twin.getBoundingClientRect());
      return;
    }
  }
  pane.scrollTop = ratio * (pane.scrollHeight - pane.clientHeight);
}));

reviewPanes.forEach((pane) => {
  pane.addEventListener("focusin", () => { lastPane = pane; });
  pane.addEventListener("keydown", (event) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    // По коду клавиши: N / P работают и в русской раскладке.
    if (event.code === "KeyN" || event.code === "KeyP") {
      event.preventDefault();
      step(event.code === "KeyN" ? 1 : -1);
    } else if (event.key === "Enter" && picked && pane.contains(picked)) {
      event.preventDefault();
      pair();
    } else if (event.key === "Escape" && picked) {
      select(null);
      pane.focus();
    }
  });
});

document.querySelectorAll("[data-step]").forEach((button) => button.addEventListener("click", () => step(Number(button.dataset.step))));

// Легенда: нажатые кнопки оставляют выделенными только свои метки (тип, блокировка, утечка, открытое); N / P ходят по ним.
const legendChips = [...document.querySelectorAll("[data-legend]")];
legendChips.forEach((chip) => chip.addEventListener("click", () => {
  chip.setAttribute("aria-pressed", String(chip.getAttribute("aria-pressed") !== "true"));
  const on = legendChips.filter((item) => item.getAttribute("aria-pressed") === "true").map((item) => item.dataset.legend);
  reviewPanes.forEach((pane) => {
    pane.classList.toggle("only", on.length > 0);
    pane.querySelectorAll("mark").forEach((mark) => mark.classList.toggle("pick", on.some((name) => mark.classList.contains(name))));
  });
}));

// Синхронная прокрутка — по доле высоты (тексты разной длины). echo — панель, которую прокрутил этот обработчик: её
// событие обратно не отражается. Включённая — запоминается в этом браузере.
document.querySelectorAll("[data-sync-scroll]").forEach((button) => {
  let on = false;
  let echo = null;
  try { on = localStorage.getItem("cleaner-sync-scroll") === "1"; } catch (error) { /* выключена */ }
  button.setAttribute("aria-pressed", String(on));
  button.addEventListener("click", () => {
    on = !on;
    button.setAttribute("aria-pressed", String(on));
    try { localStorage.setItem("cleaner-sync-scroll", on ? "1" : "0"); } catch (error) { /* до перезагрузки */ }
  });
  reviewPanes.forEach((pane) => pane.addEventListener("scroll", () => {
    if (echo === pane) { echo = null; return; }
    const other = reviewPanes.find((candidate) => candidate !== pane);
    if (!on || !other) return;
    const range = pane.scrollHeight - pane.clientHeight;
    const target = range > 0 ? (pane.scrollTop / range) * (other.scrollHeight - other.clientHeight) : 0;
    if (Math.abs(other.scrollTop - target) < 1) return;
    echo = other;
    other.scrollTop = target;
  }, { passive: true }));
});

// Поиск по обеим панелям: совпадения — CSS Custom Highlight API (разметку текста не трогает), без него — счётчик и
// переходы. Без учёта регистра, если строчные буквы той же длины. Не больше FIND_LIMIT совпадений — DOM и подсветка
// ограничены и на длинном тексте.
const FIND_LIMIT = 1000;
document.querySelectorAll("#review-find").forEach((field) => {
  const found = document.getElementById("review-found");
  const highlights = window.CSS && CSS.highlights;
  // Текст панели неизменен — текстовые узлы и их начала считаются один раз.
  const indexes = new Map(reviewPanes.map((pane) => {
    const walker = document.createTreeWalker(pane, NodeFilter.SHOW_TEXT);
    const nodes = [];
    const starts = [];
    let length = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      nodes.push(node);
      starts.push(length);
      length += node.data.length;
    }
    return [pane, { nodes, starts, text: nodes.map((node) => node.data).join("") }];
  }));
  const point = ({ nodes, starts }, offset, end) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (end ? starts[mid] < offset : starts[mid] <= offset) low = mid;
      else high = mid - 1;
    }
    return [nodes[low], offset - starts[low]];
  };
  let hits = [];
  const counts = new Map();
  let current = -1;
  const paint = () => {
    if (highlights) {
      highlights.set("review-find", new Highlight(...hits.map((hit) => hit.range)));
      highlights.set("review-find-current", new Highlight(...(current >= 0 ? [hits[current].range] : [])));
    }
    const totals = reviewPanes.map((pane) => `${pane.getAttribute("aria-label").toLowerCase()} ${counts.get(pane) || 0}`);
    const message = [...counts.values()].some((count) => count > FIND_LIMIT)
      ? "{index} из {count} (переходы по первым совпадениям каждой панели) · {panes}" : "{index} из {count} · {panes}";
    found.textContent = !field.value ? "" : hits.length
      ? uiText(message, { index: current + 1, count: hits.length, panes: totals.join(", ") }) : uiText("Не найдено");
    if (current >= 0) {
      showReviewPane(hits[current].pane);
      reveal(hits[current].pane, hits[current].range.getBoundingClientRect());
      const hit = hits[current].range.getBoundingClientRect();
      const top = document.querySelector(".review-brief")?.getBoundingClientRect().bottom || 0;
      const bottom = (window.visualViewport?.height || innerHeight) + (window.visualViewport?.offsetTop || 0);
      if (hit.top < top || hit.bottom > bottom) {
        const main = document.querySelector("main");
        const delta = hit.top - (top + bottom) / 2;
        if (main.scrollHeight > main.clientHeight) main.scrollTop += delta;
        else window.scrollBy(0, delta);
      }
    }
  };
  let timer = null;
  let searched = "";                    // запрос, по которому собраны hits
  const search = (only = null) => {
    clearTimeout(timer);
    searched = field.value;
    hits = [];
    counts.clear();
    for (const pane of only ? [only] : reviewPanes) {
      const index = indexes.get(pane);
      if (!field.value || !index.nodes.length) continue;
      const lower = index.text.toLowerCase();
      const fold = lower.length === index.text.length;
      const text = fold ? lower : index.text;
      const needle = fold ? field.value.toLowerCase() : field.value;
      let count = 0;
      for (let at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + needle.length)) {
        count += 1;
        if (count > FIND_LIMIT) continue;
        const range = document.createRange();
        range.setStart(...point(index, at, false));
        range.setEnd(...point(index, at + needle.length, true));
        hits.push({ pane, range });
      }
      counts.set(pane, count);
    }
    current = hits.length ? 0 : -1;
    paint();
  };
  // Запрос ещё не искали (Enter или кнопка до конца паузы ввода) — искать и встать на первое, иначе — соседнее.
  const go = (direction) => {
    if (field.value !== searched) { search(); return; }
    if (!hits.length) return;
    current = (current + direction + hits.length) % hits.length;
    paint();
  };
  field.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(search, 150); });
  field.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    go(event.shiftKey ? -1 : 1);
  });
  document.querySelectorAll("[data-find]").forEach((button) => button.addEventListener("click", () => go(Number(button.dataset.find))));
  document.querySelectorAll("[data-risk-clue]").forEach((button) => button.addEventListener("click", () => {
    const pane = document.getElementById("sanitized");
    field.value = button.dataset.riskClue;
    field.closest("details")?.setAttribute("open", "");
    search(pane);
    pane.focus();
    pane.scrollIntoView({ block: "nearest" });
  }));
  document.querySelectorAll("[data-original-offset]").forEach((button) => button.addEventListener("click", () => {
    const pane = document.getElementById("original");
    const chars = Array.from(pane.textContent);
    const start = Number(button.dataset.originalOffset);
    const range = document.createRange();
    range.setStart(...point(indexes.get(pane), chars.slice(0, start).join("").length, false));
    range.setEnd(...point(indexes.get(pane), chars.slice(0, start + Number(button.dataset.length)).join("").length, true));
    showReviewPane(pane);
    document.getSelection().removeAllRanges();
    document.getSelection().addRange(range);
    pane.scrollIntoView({block: "center"});
    reveal(pane, range.getBoundingClientRect());
  }));
  document.querySelectorAll("[data-pdf-offset]").forEach((button) => button.addEventListener("click", () => {
    const pane = document.getElementById("original");
    const index = indexes.get(pane);
    const offset = Number(button.dataset.pdfOffset);
    if (button.dataset.pdfGaps) {
      const gaps = button.dataset.pdfGaps.split(",");
      button.dataset.pdfOffset = gaps[(gaps.indexOf(String(offset)) + 1) % gaps.length];
    }
    if (offset >= index.text.length) return;
    const range = document.createRange();
    range.setStart(...point(index, offset, false));
    range.setEnd(...point(index, offset + 1, true));
    showReviewPane(pane);
    pane.focus();
    reveal(pane, range.getBoundingClientRect());
    pane.scrollIntoView({ block: "nearest" });
  }));
});

document.querySelectorAll(".review-issues").forEach((bar) => {
  const entries = [];
  for (const selector of ["#original .blocked", "#sanitized .leak", "#original .opened", "[data-gap]", ".review-explanation .warn", "[data-review-hint]"]) {
    document.querySelectorAll(selector).forEach((node) => entries.push(node));
  }
  if (!entries.length) return;
  bar.hidden = false;
  let index = 0, started = false;
  function go(step) {
    if (step) {
      index = started ? (index + step + entries.length) % entries.length : (step > 0 ? 0 : entries.length - 1);
      started = true;
    }
    const node = entries[index];
    const reason = node.dataset.gap ? uiText("Страница {number}. Сверьте с файлом или загрузите заново.", {number: node.dataset.gap})
      : node.title || node.textContent;
    bar.querySelector('[role="status"]').textContent = uiText("{index} из {count}", {index: index + 1, count: entries.length}) + " · " + reason;
    if (!step) return;
    if (node.matches("mark")) {
      select(node, true);
      const twin = node.dataset.occurrence && document.querySelector('#sanitized [data-occurrence="' + CSS.escape(node.dataset.occurrence) + '"]');
      if (twin) reveal(paneOf(twin), twin.getBoundingClientRect());
    } else {
      const details = node.closest("details");
      if (details) details.open = true;
      node.scrollIntoView({block: "nearest"});
    }
  }
  bar.querySelectorAll("[data-issue]").forEach((btn) => btn.addEventListener("click", () => go(Number(btn.dataset.issue))));
  if (entries.length === 1) {
    bar.querySelector('[data-issue="-1"]').hidden = true;
    bar.querySelector('[data-issue="1"]').textContent = uiText("Перейти");
  }
  go(0);
});
