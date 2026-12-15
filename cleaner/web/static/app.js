// Копирование, парная подсветка замен (FR-6.1) и выделение фрагмента оригинала (FR-6.3).
"use strict";

const clientMessages = JSON.parse(document.body.dataset.messages || "{}");

function uiText(message, values) {
  const text = Object.hasOwn(clientMessages, message) ? clientMessages[message] : message;
  return values ? text.replace(/\{(\w+)\}/g, (match, key) => values[key] ?? match) : text;
}

function requestPage(url, options) {
  if (!document.body.dataset.workspaceOrigin) return fetch(url, options);
  const headers = new Headers(options?.headers);
  headers.set("X-Cleaner-Workspace", "1");
  return fetch(url, { ...options, headers }).then((response) => {
    if (response.status === 401) location.reload();
    return response;
  });
}

// Объявления для экранных читалок: подпись кнопки меняется молча, а область role=status читается. Область — с загрузки:
// созданную в момент объявления читалка пропускает.
const live = document.createElement("span");
live.className = "sr-only";
live.setAttribute("role", "status");
document.body.append(live);

// Итог копирования — на кнопке словом (и цветом, data-state), через несколько секунд подпись прежняя.
const copyTimers = new WeakMap();
function copyState(button, text, state, ms) {
  let status = button.nextElementSibling;
  if (!status?.hasAttribute("data-copy-status")) {
    status = document.createElement("span");
    status.dataset.copyStatus = "";
    status.setAttribute("role", "status");
    button.after(status);
  }
  status.textContent = text;
  button.dataset.state = state;
  live.textContent = text;
  clearTimeout(copyTimers.get(button));
  copyTimers.set(button, setTimeout(() => { status.textContent = ""; delete button.dataset.state; }, ms));
}

async function rememberManualRequest(button) {
  const { manualCopied, manualCsrf, manualReceipt } = button.dataset;
  const { card, digest } = button.dataset;
  if (!manualReceipt && !card) return;
  const body = new URLSearchParams({ csrf: manualCsrf, ...(card ? { card, digest } : { receipt: manualReceipt }) });
  const response = await requestPage(manualCopied, { method: "POST", body, credentials: "same-origin", keepalive: true });
  if (!response.ok) throw new Error(uiText("Не удалось сохранить состав запроса"));
}

function showManualCopyError(button) {
  copyState(button, uiText("Скопировано. Вставьте ответ на этой странице"), "failed", 8000);
}

const picks = document.getElementById("request-pick");
if (picks) {
  function checkSelection() {
    const changed = [...picks.querySelectorAll("input[type=checkbox]")].some((field) => field.checked !== field.defaultChecked);
    document.querySelectorAll("[data-deliver]").forEach((button) => { button.disabled = changed; });
    const panel = document.querySelector("[data-prepared]");
    if (panel) panel.hidden = changed;
  }
  picks.addEventListener("change", checkSelection);
  window.addEventListener("pageshow", checkSelection);
  checkSelection();
}
const manualCopy = document.querySelector("[data-manual-receipt]");
if (manualCopy) {
  document.addEventListener("copy", () => {
    if (manualCopy.disabled) return;
    const selection = document.getSelection();
    const source = document.getElementById(manualCopy.dataset.copy);
    if (selection && !selection.isCollapsed && source.contains(selection.anchorNode) &&
        source.contains(selection.focusNode) && selection.toString().trim() === source.textContent.trim()) {
      rememberManualRequest(manualCopy).catch(() => showManualCopyError(manualCopy));
    }
  });
}

document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-copy]");
  if (button) {
    const source = document.getElementById(button.dataset.copy);
    // Буфер запрещён браузером или недоступен (адрес не https и не петля — navigator.clipboard нет): текст выделяется,
    // и его копируют сами.
    const failed = () => {
      const range = document.createRange();
      range.selectNodeContents(source);
      const selection = document.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      copyState(button, uiText("Не удалось скопировать — текст выделен, нажмите Ctrl+C"), "failed", 8000);
    };
    if (!navigator.clipboard) { failed(); return; }
    navigator.clipboard.writeText(source.textContent).then(() => {
      rememberManualRequest(button).then(
        () => copyState(button, button.dataset.copyDone || uiText("Скопировано"), "done", 2000),
        () => showManualCopyError(button),
      );
    }, failed);
    return;
  }
  // Кнопки рабочего места проверки и карточка «Почему скрыто» выбор не снимают (select — ниже).
  if (event.target.closest("[data-review-tools], #why")) return;
  select(event.target.closest("mark"));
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

// Перезагрузка по опросу или по концу потока. Ленту прокручивает она сама, а страницу проверки — main, а не окно,
// и их место браузер не восстанавливает. Оно кладётся в состояние этой записи истории (history.state — не хранилище:
// живёт в этой вкладке, на этой записи) и возвращается при загрузке: у ленты, если читали не конец, — верхний
// видимый элемент и сдвиг от его верха (элемент, а не scrollTop: выросший выше элемент — повтор старого текста —
// иначе сдвинул бы место чтения); у main — scrollTop (на проверке перезагружает итог проверки риска, а всё выше
// вкладок остаётся прежним; без этого вкладка с итогом уходила под край окна).
function refresh() {
  const place = { ...history.state };
  const feed = document.querySelector("[data-scroll-end]");
  if (feed && feed.scrollHeight - feed.scrollTop - feed.clientHeight > 2) {
    const top = feed.getBoundingClientRect().top;
    const item = [...feed.children].find((element) => element.getBoundingClientRect().bottom > top);
    if (item) place.feed = { item: item.id, offset: top - item.getBoundingClientRect().top };
  }
  const main = document.querySelector("main");
  if (main && main.scrollTop > 0) place.main = main.scrollTop;
  // Панели «Оригинал» и «Очищенный» на проверке прокручиваются сами (pre.text с id) — их места тоже.
  const panes = [...document.querySelectorAll("pre.text[id]")].filter((pane) => pane.scrollTop > 0);
  if (panes.length) place.panes = Object.fromEntries(panes.map((pane) => [pane.id, pane.scrollTop]));
  history.replaceState(place, "");
  window.location.reload();
}

// Начатый, но не отправленный ввод: перезагрузка его сбросила бы (поля браузер восстанавливает не всегда, выбор файла —
// никогда). Скрытые поля пишет сервер — не в счёт; список без selected в разметке исходно стоит на первом варианте.
// Форма входа (data-no-draft) и поле, заполненное выделением в «Оригинале» (data-from-selection), пропускаются.
function editing(exceptForm = null) {
  return [...document.querySelectorAll("input, textarea, select")].some((field) => {
    if (!field.form || field.form.method.toLowerCase() !== "post" || field.form === exceptForm ||
        field.form.hasAttribute("data-no-draft") ||
        field.type === "hidden" || field.disabled || "fromSelection" in field.dataset) return false;
    if (field.type === "file") return field.files.length > 0;
    if (field.type === "checkbox" || field.type === "radio") return field.checked !== field.defaultChecked;
    if (field.tagName === "SELECT") {
      const options = [...field.options];
      if (field.multiple) return options.some((option) => option.selected !== option.defaultSelected);
      return options.length > 0 && field.selectedIndex !== Math.max(0, options.findIndex((option) => option.defaultSelected));
    }
    return field.value !== field.defaultValue;
  });
}

// Черновики остаются только в DOM текущей вкладки. Предупреждение покрывает ссылки, другую форму, перезагрузку
// и закрытие вкладки; отправка своей формы считается явным завершением ввода.
let leaving = false;
window.addEventListener("pageshow", () => { leaving = false; });
const leaveMessage = uiText("На странице есть неотправленный ввод. Уйти и потерять изменения?");
window.addEventListener("beforeunload", (event) => {
  if (leaving || !editing()) return;
  event.preventDefault();
  event.returnValue = "";
});
document.addEventListener("click", (event) => {
  const link = event.target.closest("a[href]");
  if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey ||
      event.button !== 0 || link.target === "_blank" || link.hasAttribute("download")) return;
  const target = new URL(link.href, location.href);
  if (target.origin === location.origin && target.pathname === location.pathname && target.search === location.search && target.hash) return;
  if (!editing()) return;
  if (!window.confirm(leaveMessage)) { event.preventDefault(); return; }
  leaving = true;
  queueMicrotask(() => { if (event.defaultPrevented) leaving = false; });
});
document.querySelectorAll("[data-max-chars] textarea").forEach((field) => {
  const max = Number(field.closest("[data-max-chars]").dataset.maxChars);
  const count = document.createElement("small");
  field.after(count);
  const update = () => {
    const n = Array.from(field.value).length;
    count.hidden = !n;
    count.textContent = n + " / " + max + (n > max ? " (+" + (n - max) + ")" : "");
    field.setCustomValidity(n > max ? uiText("Сократите текст") : "");
  };
  field.addEventListener("input", update);
  field.form.addEventListener("reset", () => queueMicrotask(update));
  update();
});

document.querySelectorAll(".composer form.compose").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    if (!editing(form) || !form.matches('.upload-compose, [action$="/input"]')) return;
    event.preventDefault();
    const button = form.querySelector(".primary");
    if (button.disabled) return;
    const body = new FormData(form);
    const status = document.createElement("p");
    form.querySelector("[role=alert]")?.remove();
    status.role = "alert";
    form.append(status);
    button.disabled = true;
    try {
      const response = await requestPage(form.action, {method: "POST", body});
      const doc = new DOMParser().parseFromString(await response.text(), "text/html");
      if (!response.ok) throw new Error(doc.querySelector("main p")?.textContent || response.status);
      form.reset();
      form.querySelector("[data-upload-batch]")?.dispatchEvent(new Event("change"));
      const updated = await requestPage(location.href);
      const html = new DOMParser().parseFromString(await updated.text(), "text/html");
      const feed = document.querySelector(".work.chat .feed");
      const next = html.querySelector(".work.chat .feed");
      if (!next) throw new Error(uiText("Обновите страницу"));
      feed.replaceChildren(...next.children);
      feed.scrollTop = feed.scrollHeight;
      document.querySelector(".work.chat .route").replaceWith(html.querySelector(".work.chat .route"));
      feed.querySelectorAll("[data-poll]").forEach((el) => watchStatus(el, () => reload(finishedName(el))));
      status.textContent = uiText("Сообщение добавлено");
    } catch (error) {
      status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
});

document.addEventListener("submit", (event) => {
  if (event.defaultPrevented) return;
  if (editing(event.target) && !window.confirm(leaveMessage)) {
    event.preventDefault();
    if (event.target.matches("[data-auto-submit]")) event.target.reset();
    return;
  }
  leaving = true;
  queueMicrotask(() => { if (event.defaultPrevented) leaving = false; });
});

// Только меню действий; обычные details с пояснениями остаются независимыми.
const actionMenus = [...document.querySelectorAll("details.menu, details.inline")];
const menuSummary = (menu) => menu.querySelector(":scope > summary");
function closeMenu(menu, focus = false) {
  menu.open = false;
  menuSummary(menu)?.setAttribute("aria-expanded", "false");
  if (focus) menuSummary(menu)?.focus({ preventScroll: true });
}
actionMenus.forEach((menu) => {
  menuSummary(menu)?.setAttribute("aria-expanded", String(menu.open));
  menu.addEventListener("toggle", () => {
    menuSummary(menu)?.setAttribute("aria-expanded", String(menu.open));
    if (menu.open) actionMenus.filter((other) => other !== menu && other.open).forEach((other) => closeMenu(other));
  });
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  const open = actionMenus.find((menu) => menu.open);
  if (open) { event.preventDefault(); closeMenu(open, true); }
});
document.addEventListener("click", (event) => {
  actionMenus.filter((menu) => menu.open && !menu.contains(event.target)).forEach((menu) => {
    closeMenu(menu, !event.target.closest("a, button, input, select, textarea, summary"));
  });
});

// Последовательная выдача ключа; без JS остаётся прежняя полная форма. В хранилище идут только настройки вида.
document.querySelectorAll("[data-key-form]").forEach((form) => {
  const mode = form.querySelector("[data-key-mode]");
  const provider = form.querySelector("[data-key-provider]");
  const summary = form.querySelector("[data-key-summary]");
  mode.name = "key_mode";
  const display = (element, on) => {
    if (!element) return;
    element.hidden = !on;
    element.querySelectorAll("input, select").forEach((field) => { field.disabled = !on; });
  };
  const update = () => {
    for (const option of provider.options) {
      const matches = (option.dataset.mode || "api") === mode.value;
      option.hidden = !matches;
      option.disabled = !matches;
    }
    if (provider.selectedOptions[0]?.disabled) provider.value = [...provider.options].find((option) => !option.disabled)?.value || "";
    const agent = !["api", "isolated"].includes(mode.value);
    form.querySelectorAll("[data-rights]").forEach((el) => { el.hidden = el.dataset.rights !== mode.value; });
    display(form.querySelector("[data-key-access]"), agent);
    display(form.querySelector("[data-key-subscription]"), mode.value === "subscription");
    display(form.querySelector("[data-key-layers]"), agent);
    // Ключ Studio: защиту адресов чужих узлов служба не снимает — отметки нет.
    form.querySelectorAll("[data-key-restore]").forEach((element) => display(element, agent && mode.value !== "client"));
    form.querySelectorAll("[data-key-models]").forEach((group) => display(group, mode.value === "connection" && group.dataset.keyModels === provider.value));
    const selected = provider.selectedOptions[0];
    const checked = [...form.querySelectorAll("[data-key-models] input:checked")].filter((field) => !field.disabled);
    const models = mode.value === "client" ? uiText("выбирает Studio у провайдера из запроса")
      : mode.value === "subscription" ? form.elements.sub_models?.value.trim() : checked.map((field) => field.parentElement.textContent.trim()).join(", ");
    const layers = ["1–3", ...["ner", "llm"].flatMap((name, i) => form.elements[name]?.checked ? [String(i + 4)] : [])];
    const details = agent
      ? uiText("Протокол: {protocol}. Доступ: {connection}. Модели: {models}. Слои: {layers}. Автоматическая отправка запросов агента без подтверждения каждого хода.", {
        protocol: selected.dataset.protocol, connection: selected.dataset.connection,
        models: models || uiText("все модели выбранного доступа"), layers: layers.join(", "),
      })
      : mode.selectedOptions[0].textContent;
    const relaxed = agent && mode.value !== "client" && form.elements.restore_foreign?.checked;
    summary.classList.toggle("warn", !!relaxed);
    summary.textContent = uiText("Владелец: {owner}. {details}", { owner: form.dataset.owner, details });
    if (agent) summary.textContent += " " + uiText(relaxed ? "Защита ослаблена. Секреты в чужих адресах восстанавливаются." : "Секреты в чужих адресах остаются скрытыми.");
  };
  mode.addEventListener("change", () => { if (form.elements.restore_foreign) form.elements.restore_foreign.checked = false; });
  form.addEventListener("change", update);
  form.addEventListener("input", update);
  update();
});

const editedDictionaryRow = document.querySelector("[data-dictionary-focus]");
if (editedDictionaryRow) editedDictionaryRow.focus();

// Предварительный список — имена и объём локально, содержимое читается лишь после явной отправки формы.
document.querySelectorAll("[data-upload-batch]").forEach((field) => {
  const preview = field.form.querySelector("[data-upload-preview]");
  const options = new WeakMap();
  const encodings = new WeakMap();
  const rawCsv = new WeakMap();
  const add = document.createElement("button");
  add.type = "button";
  add.textContent = uiText("Добавить файлы");
  add.disabled = field.disabled;
  field.after(add);
  add.addEventListener("click", () => {
    const picker = document.createElement("input");
    picker.type = "file";
    picker.multiple = true;
    picker.addEventListener("change", () => {
      const batch = new DataTransfer();
      [...field.files, ...picker.files].forEach((file) => batch.items.add(file));
      field.files = batch.files;
      field.dispatchEvent(new Event("change", { bubbles: true }));
    });
    picker.click();
  });
  const locale = document.documentElement.lang || "ru";
  const size = (bytes) => bytes < 1024 ? uiText("{size} Б", { size: bytes }) : bytes < 1048576
    ? uiText("{size} КБ", { size: (bytes / 1024).toLocaleString(locale, { maximumFractionDigits: 1 }) })
    : uiText("{size} МБ", { size: (bytes / 1048576).toLocaleString(locale, { maximumFractionDigits: 2 }) });
  field.addEventListener("change", () => {
    const files = [...field.files];
    for (const option of field.form.querySelectorAll('input[name="strict_config"], input[name="ocr"]')) {
      option.disabled = files.length > 0;
      option.closest("label").hidden = option.disabled;
    }
    const total = files.reduce((sum, file) => sum + file.size, 0);
    const invalid = files.length > 10 || total > Number(field.dataset.maxBytes);
    field.setCustomValidity(invalid ? uiText("Выберите до 10 файлов с общим объёмом в пределах лимита пакета.") : "");
    preview.replaceChildren();
    if (!files.length) { preview.hidden = true; return; }
    preview.hidden = false;
    const title = document.createElement("p");
    const message = invalid ? "Файлов: {count}; всего {size} — превышен лимит пакета." : "Файлов: {count}; всего {size}.";
    title.textContent = uiText(message, { count: files.length, size: size(total) });
    title.textContent += " " + uiText("Осталось мест {count}, объём {size}", {count: Math.max(0, 10 - files.length), size: size(Math.max(0, Number(field.dataset.maxBytes) - total))});
    preview.append(title);
    const list = document.createElement("ul");
    files.forEach((file, index) => {
      const row = document.createElement("li");
      const invalidFile = !file.size ? uiText("Файл пустой") : /\.(?:doc|xls|ppt|rtf)$/i.test(file.name)
        ? uiText("Сохраните файл в современном формате Office или TXT") : "";
      if (invalidFile) {
        field.setCustomValidity(invalidFile);
        row.className = "flash bad";
        row.textContent = file.name + " · " + invalidFile;
      } else {
        row.textContent = uiText("{name} · {size} · готов к загрузке", { name: file.name, size: size(file.size) });
      }
      if (files.slice(0, index).some((other) => other.name === file.name && other.size === file.size && other.lastModified === file.lastModified)) {
        row.append(" · " + uiText("Возможный повтор"));
      }
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = uiText("Убрать");
      remove.addEventListener("click", () => {
        const kept = new DataTransfer();
        files.forEach((entry, n) => { if (index !== n) kept.items.add(entry); });
        field.files = kept.files;
        field.dispatchEvent(new Event("change", { bubbles: true }));
      });
      row.append(" ", remove);
      if (invalidFile) { list.append(row); return; }
      const pdf = /\.pdf$/i.test(file.name);
      // Как на сервере, произвольное расширение может принадлежать текстовому файлу.
      const documentFormat = /\.(docx?|xlsx?|pptx?|png|jpe?g|html?|eml|msg|rtf)$/i.test(file.name);
      if (pdf || !documentFormat) {
        const option = document.createElement("input");
        option.type = "checkbox";
        option.name = (pdf ? "ocr-" : "strict-") + index;
        if (pdf && field.dataset.gateway === "0") option.disabled = true;
        option.value = pdf ? "all" : "yes";
        const id = file;
        option.checked = options.get(id) ?? !!field.form.elements[pdf ? "ocr" : "strict_config"]?.checked;
        option.defaultChecked = option.checked;
        option.addEventListener("change", () => options.set(id, option.checked));
        const label = document.createElement("label");
        label.append(option, pdf ? " OCR" : uiText(" Строгий режим"));
        row.append(" ", label);
      }
      if (!pdf && !documentFormat) {
        const choices = { "": uiText("Автоматически"), "utf-8": "UTF-8", cp1251: "Windows-1251", cp866: "CP866" };
        const selection = document.createElement("select");
        selection.name = "encoding-" + index;
        for (const [encoding, caption] of Object.entries(choices)) {
          selection.add(new Option(caption, encoding));
        }
        selection.value = encodings.get(file) || "";
        const label = document.createElement("label");
        label.append(uiText("Кодировка файла"), " ", selection);
        const sample = document.createElement("pre");
        const showSample = async () => {
          const encoding = selection.value;
          const csv = /\.csv$/i.test(file.name);
          sample.hidden = !encoding && !csv;
          if (sample.hidden) { sample.textContent = ""; return; }
          try {
            const bytes = new Uint8Array(await file.slice(0, Number(field.dataset.maxBytes)).arrayBuffer());
            if (selection.value !== encoding) return;
            const decoded = new TextDecoder(encoding === "cp866" ? "ibm866" : encoding === "cp1251" ? "windows-1251" : encoding || "utf-8");
            const offset = Math.max(0, bytes.findIndex((byte) => byte > 127) - 40);
            const start = csv ? 0 : offset;
            const source = decoded.decode(bytes.subarray(start, start + 2048));
            sample.textContent = source.split(/\r?\n/, 4).join("\n");
            if (csv && !rawCsv.get(file)) {
              const first = source.split(/\r?\n/, 1)[0].replace(/"(?:[^"]|"")*"/g, "");
              const delimiter = [";", ",", "\t"].find((d) => first.includes(d));
              if (delimiter) {
                const rows = [[]];
                let quoted = false, cell = "";
                for (let i = 0; i < source.length && rows.length <= 4; i++) {
                  const c = source[i];
                  if (c === '"') {
                    if (quoted && source[i + 1] === '"') { cell += '"'; i++; }
                    else quoted = !quoted;
                  } else if (!quoted && (c === delimiter || c === "\n")) {
                    rows.at(-1).push(cell);
                    cell = "";
                    if (c === "\n") rows.push([]);
                  } else if (c !== "\r") cell += c === "\n" ? "<br>" : c;
                }
                rows.at(-1).push(cell);
                sample.textContent = uiText("Разделитель") + " " + JSON.stringify(delimiter) + "\n" +
                  rows.slice(0, 4).map((cells) => cells.join(" | ")).join("\n");
              }
            }
          } catch {
            if (selection.value === encoding) sample.textContent = uiText("Не удалось показать файл.");
          }
        };
        selection.addEventListener("change", () => {
          encodings.set(file, selection.value);
          showSample();
        });
        if (/\.csv$/i.test(file.name)) {
          const raw = document.createElement("input");
          raw.type = "checkbox";
          raw.name = "csv-raw-" + index;
          raw.value = "yes";
          raw.checked = rawCsv.get(file) || false;
          raw.addEventListener("change", () => { rawCsv.set(file, raw.checked); showSample(); });
          const caption = document.createElement("label");
          caption.append(raw, uiText("Оставить CSV текстом"));
          row.append(caption);
        }
        row.append(" ", label, sample);
        showSample();
      }
      list.append(row);
    });
    preview.append(list);
  });
});

// Снимок экрана из буфера (Ctrl+V на странице чата без текста в буфере) — в поле «Файлы» к уже выбранным: тот же путь
// загрузки, тот же предел пакета (проверка выше по change) и то же распознавание PNG и JPEG; ничего не отправляется и не
// хранится, пока не нажата кнопка формы. Вставка текста не перехватывается.
document.addEventListener("paste", (event) => {
  const fields = [...document.querySelectorAll("[data-upload-batch]")];
  const targetForm = event.target.closest?.("form");
  const targetComposer = event.target.closest?.(".composer");
  const targets = fields.filter((field) => field.form === targetForm || (targetComposer && targetComposer.contains(field)));
  const field = targets.length === 1 ? targets[0] : fields.length === 1 ? fields[0] : null;
  if (!field) return;
  const types = { "image/png": "png", "image/jpeg": "jpg" };
  const data = event.clipboardData;
  if (!data || data.types.includes("text/plain") || typeof DataTransfer !== "function") return;
  const images = [...data.files].filter((file) => file.type in types);
  if (!images.length) return;
  event.preventDefault();
  const files = new DataTransfer();
  [...field.files].forEach((file) => files.items.add(file));
  images.forEach((file) => {
    files.items.add(new File([file], `screenshot-${files.items.length + 1}.${types[file.type]}`, { type: file.type }));
  });
  field.files = files.files;
  field.dispatchEvent(new Event("change", { bubbles: true }));
  field.closest(".composer")?.querySelector('[data-tab="file"]')?.click();
});

// Выбор облачной модели — одним действием: список отправляет свою форму (кнопка «Выбрать» видна только без JS).
document.querySelectorAll("[data-auto-submit]").forEach((form) => {
  form.addEventListener("change", () => form.requestSubmit());
});

// Ctrl+Enter (⌘+Enter) в поле редактора чата отправляет его форму — с проверкой обязательных полей, как кнопка.
document.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey) || event.isComposing) return;
  const form = event.target.closest?.(".composer form.compose, .conversation-compose form");
  if (!form || form.querySelector("button:not([type='button'])")?.disabled) return;
  event.preventDefault();
  form.requestSubmit();
});

// По концу задания, проверки риска или потока страница перезагружается, если ввод не начат. Иначе — строка над
// страницей: что готово и кнопка «Обновить результат», которую нажимают, когда закончат; опрос больше не нужен.
const finished = [];
let note = null;
function reload(what) {
  if (!editing()) { refresh(); return; }
  if (!finished.includes(what)) finished.push(what);
  if (!note) {
    note = document.createElement("div");
    note.className = "reload-note";
    note.setAttribute("role", "status");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = uiText("Обновить результат");
    button.title = uiText("Перезагрузить страницу: не отправленный ввод в формах пропадёт");
    button.addEventListener("click", refresh);
    note.append(document.createElement("span"), button);
    document.querySelector("main").before(note);
  }
  note.firstChild.textContent = uiText("Готово: {jobs}. Страница не обновлена, чтобы не сбросить ваш ввод.",
    { jobs: finished.join(", ") });
}

// Что готово — для строки выше: заголовок элемента ленты, иначе (проверка) — что именно шло.
function finishedName(element) {
  const title = element.closest(".item") && element.closest(".item").querySelector(".title");
  if (title) return title.textContent.trim();
  return uiText(element.dataset.pollField === "risk" ? "проверка остаточного риска" : "обработка текста");
}

// Ответ облачной модели по мере получения (раздел 14): события сервера несут весь восстановленный к этому
// моменту текст; по «done» страница перезагружается и показывает полное восстановление с выделением.
document.querySelectorAll("[data-stream]").forEach((element) => {
  let url = element.dataset.stream;
  if (document.body.dataset.workspaceOrigin) {
    const streamUrl = new URL(url, location.href);
    streamUrl.searchParams.set("workspace_stream", "1");
    url = streamUrl.href;
  }
  const source = new EventSource(url);
  let failures = 0;
  source.onopen = () => { failures = 0; };
  source.addEventListener("started", () => {
    const label = element.closest(".item")?.querySelector("[data-sending]");
    if (label) label.textContent = label.dataset.sending;
  });
  source.onmessage = (event) => {
    element.classList.remove("muted");
    element.textContent = JSON.parse(event.data).text;
  };
  source.addEventListener("done", () => { source.close(); reload(finishedName(element)); });
  source.onerror = () => {
    if (source.readyState !== EventSource.CLOSED && ++failures < 3) return;
    source.close();
    const message = document.createElement("p");
    message.className = "muted";
    message.setAttribute("role", "status");
    message.textContent = uiText("Поток ответа прерван. Обновите страницу, чтобы проверить результат.");
    element.after(message);
  };
});

// Опрос фоновой обработки (раздел 14): пока задание в очереди или в работе — раз в секунду.
function watchStatus(element, done) {
  let sample;
  const field = element.dataset.pollField || "status";
  const check = () => {
    if (!element.isConnected) return;
    requestPage(element.dataset.poll, { credentials: "same-origin", cache: "no-store" })
      // Элемента или чата больше нет, сеанс кончился (переход на вход) — ждать нечего: перезагрузка покажет, что стало.
      // Иначе вкладка на удалённом элементе опрашивала бы службу вечно. Сеть и ответ 5xx — временное, опрос идёт дальше.
      .then((response) => (response.redirected || (response.status >= 400 && response.status < 500)
        ? { [field]: "gone" } : response.ok ? response.json() : null))
      .then((state) => {
        if (!element.isConnected) return;
        if (!state) { setTimeout(check, 5000); return; }
        const progress = element.querySelector("[data-progress]");
        const label = element.querySelector("[data-running]");
        if (label && state[field] === "running") label.textContent = label.dataset.running;
        if (progress) {
          progress.textContent = state.progress || "";
          const parts = /^(.*?)(\d+)\/(\d+)$/.exec(state.progress || "");
          if (parts) {
            const [, step, n, total] = parts;
            if (!sample || step !== sample.step) sample = {step, n: Number(n), time: performance.now()};
            if (+n > sample.n && +n < +total) {
              const seconds = Math.ceil((performance.now() - sample.time) / 1000 * (total - n) / (n - sample.n));
              progress.textContent += " · " + uiText("до конца этапа около {seconds} с", {seconds});
            }
          }
        }
        if (state[field] === "queued" || state[field] === "running") setTimeout(check, 1000);
        else done();
      })
      .catch(() => setTimeout(check, 5000));
  };
  setTimeout(check, 1000);
}
document.querySelectorAll("[data-poll]").forEach((element) => {
  if (!element.closest("[data-conversation]")) watchStatus(element, () => reload(finishedName(element)));
});

if (/Mac|iPhone|iPad/.test(window.navigator?.platform || "")) {
  document.querySelectorAll("[data-submit-key]").forEach((node) => { node.textContent = "⌘+Enter"; });
}
const conversation = document.querySelector("[data-conversation]");
if (conversation) {
  const feed = conversation.querySelector("[data-conversation-feed]");
  const error = conversation.querySelector("[data-conversation-error]");
  const editor = conversation.querySelector("[data-message-editor]");
  const editForm = editor.querySelector("form");
  const editError = editor.querySelector("[data-message-edit-error]");
  let submitting = false;
  let refreshing = null;
  let refreshNeeded = false;
  let editButtonId = "";

  function showConversationError(message, target = error) {
    target.textContent = message;
    target.hidden = !message;
  }

  feed.addEventListener("click", (event) => {
    const button = event.target.closest("[data-message-edit]");
    if (!button || submitting) return;
    const { messageEdit, editUrl, editDigest, rawDigest } = button.dataset;
    editButtonId = button.id;
    editor.querySelector("h2").textContent = button.getAttribute("aria-label");
    editForm.action = editUrl;
    editForm.elements.digest.value = editDigest;
    editForm.elements.raw_digest.value = rawDigest || "";
    editForm.elements.text.value = document.getElementById(messageEdit).textContent;
    editForm.elements.text.dispatchEvent(new Event("input"));
    showConversationError("", editError);
    editor.showModal();
  });
  editor.querySelector("[data-message-edit-cancel]").addEventListener("click", () => editor.close());
  editor.addEventListener("cancel", (event) => { if (submitting) event.preventDefault(); });
  editor.addEventListener("close", () => {
    editor.querySelector("[data-revision-choice]")?.remove();
    editForm.hidden = false;
    editForm.reset();
    document.getElementById(editButtonId)?.focus({ preventScroll: true });
  });

  async function updateConversation(response, follow) {
    const html = new DOMParser().parseFromString(await response.text(), "text/html");
    const next = html.querySelector("[data-conversation-feed]");
    const choice = html.querySelector("[data-revision-choice]");
    if (choice) {
      choice.action = editForm.action;
      editForm.hidden = true;
      editor.append(choice);
      choice.querySelector("a").addEventListener("click", (event) => {
        event.preventDefault();
        choice.remove();
        editForm.hidden = false;
      });
      choice.addEventListener("submit", async (event) => {
        event.preventDefault();
        const body = new URLSearchParams(new FormData(choice, event.submitter));
        try {
          await updateConversation(await requestPage(choice.action, {method: "POST", body}), false);
          editor.close();
        } catch (failure) {
          choice.remove();
          editForm.hidden = false;
          showConversationError(failure.message, editError);
        }
      });
      return false;
    }
    if (!response.ok || !next) {
      throw new Error(html.querySelector("main.center .panel-body > p")?.textContent.trim() ||
        uiText("Переписка недоступна. Обновите страницу."));
    }
    const atEnd = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 3;
    const top = feed.getBoundingClientRect().top;
    const anchor = !follow && !atEnd && [...feed.children].find((row) => row.getBoundingClientRect().bottom > top);
    const offset = anchor ? anchor.getBoundingClientRect().top - top : 0;
    feed.replaceChildren(...next.children);
    for (const selector of ["[data-transfer-bar]", ".chat-list .current", ".jobs-count"]) {
      const current = document.querySelector(selector);
      const replacement = html.querySelector(selector);
      if (current && replacement) current.replaceWith(replacement);
      else if (current && selector === ".jobs-count") current.remove();
      else if (replacement && selector === ".jobs-count") document.querySelector(".view-menu")?.before(replacement);
    }
    const row = anchor && document.getElementById(anchor.id);
    if (follow || atEnd) feed.scrollTop = feed.scrollHeight;
    else if (row) feed.scrollTop += row.getBoundingClientRect().top - top - offset;
    watchConversation();
  }

  function refreshConversation() {
    if (submitting) { refreshNeeded = true; return; }
    if (refreshing) return;
    refreshing = requestPage(location.pathname, { credentials: "same-origin", cache: "no-store" })
      .then((response) => updateConversation(response, false))
      .catch(() => showConversationError(uiText("Не удалось обновить переписку. Обновите страницу после сохранения черновика.")))
      .finally(() => { refreshing = null; });
  }

  function watchConversation() {
    feed.querySelectorAll("[data-poll]").forEach((element) => watchStatus(element, refreshConversation));
  }
  watchConversation();

  conversation.querySelectorAll("[data-conversation-form]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (submitting) return;
      const field = form.querySelector("textarea");
      const body = new URLSearchParams(new FormData(form));
      const editing = form === editForm;
      const errorTarget = editing ? editError : error;
      const buttons = conversation.querySelectorAll("[data-conversation-form] button:enabled");
      submitting = true;
      field.readOnly = true;
      buttons.forEach((button) => { button.disabled = true; });
      showConversationError("", errorTarget);
      try {
        await refreshing;
        const response = await requestPage(form.action, { method: "POST", body, credentials: "same-origin" });
        if (await updateConversation(response, !editing) === false) return;
        form.reset();
        if (editing) editor.close();
        refreshNeeded = false;
        live.textContent = uiText(editing ? "Изменения сохранены" : "Сообщение добавлено");
      } catch (failure) {
        showConversationError(failure instanceof TypeError
          ? uiText("Связь с Cleaner прервалась. Проверьте переписку перед повторной отправкой.")
          : failure.message, errorTarget);
      } finally {
        field.readOnly = false;
        buttons.forEach((button) => { button.disabled = false; });
        submitting = false;
        if (refreshNeeded) { refreshNeeded = false; refreshConversation(); }
      }
    });
  });
}

// Тема (раздел 14; 09.11.2026 — три кнопки вместо круга): «Система / Светлая / Тёмная» в меню «Вид» и на входе
// ([data-theme-set]). «Система» — без data-theme и без записи в localStorage, тогда действует prefers-color-scheme.
// Нажатая кнопка — aria-pressed, по data-theme: его до отрисовки ставит theme.js.
const root = document.documentElement;
function syncTheme() {
  const current = root.dataset.theme || "system";
  document.querySelectorAll("[data-theme-set]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.themeSet === current));
  });
}
document.querySelectorAll("[data-theme-set]").forEach((button) => {
  button.addEventListener("click", () => {
    const next = button.dataset.themeSet === "light" || button.dataset.themeSet === "dark" ? button.dataset.themeSet : "";
    if (next) root.dataset.theme = next;
    else delete root.dataset.theme;
    syncTheme();
    try {
      if (next) localStorage.setItem("cleaner-theme", next);
      else localStorage.removeItem("cleaner-theme");
    } catch (error) { /* выбор — до перезагрузки */ }
  });
});
syncTheme();

// Блок, обновляемый опросом ([data-refresh] — адрес куска разметки того же блока; главная настроек, «Служба»): раз в
// 5 с, пока вкладка видна. Разметку собирает сервер с экранированием, как и всю страницу. Сеанс кончился или блока
// больше нет (переход на вход, 4xx) — опрос прекращается; сеть и 5xx — временное, опрос идёт дальше.
document.querySelectorAll("[data-refresh]").forEach((element) => {
  const timer = setInterval(() => {
    if (document.hidden) return;
    requestPage(element.dataset.refresh, { credentials: "same-origin", cache: "no-store" })
      .then((response) => {
        if (response.redirected || (response.status >= 400 && response.status < 500)) { clearInterval(timer); return null; }
        return response.ok ? response.text() : null;
      })
      .then((html) => { if (html !== null) element.innerHTML = html; })
      .catch(() => {});
  }, 5000);
});

// Вид рабочего места (меню «Вид» в шапке, кнопки свёртки списка чатов и редактора): отметка — класс view-{имя} на
// <html>, все отметки — именами через пробел в localStorage["cleaner-view"] (только оформление; theme.js ставит их до
// отрисовки). Состояние кнопок — по классам: aria-pressed у переключателей меню, aria-expanded у кнопок свёртки.
function syncView() {
  document.querySelectorAll("[data-view-toggle]").forEach((button) => {
    button.setAttribute("aria-pressed", String(root.classList.contains(`view-${button.dataset.viewToggle}`)));
  });
  document.querySelectorAll("[data-view-fold]").forEach((button) => {
    button.setAttribute("aria-expanded", String(!root.classList.contains(`view-${button.dataset.viewFold}`)));
  });
}
function setView(name, on) {
  root.classList.toggle(`view-${name}`, on);
  syncView();
  const marks = [...root.classList].filter((cls) => cls.startsWith("view-")).map((cls) => cls.slice(5));
  try {
    if (marks.length) localStorage.setItem("cleaner-view", marks.join(" "));
    else localStorage.removeItem("cleaner-view");
  } catch (error) { /* выбор — до перезагрузки */ }
}
document.addEventListener("click", (event) => {
  if (event.target.closest("[data-layout-reset]")) {
    ["side-folded", "composer-folded", "reading"].forEach((name) => setView(name, false));
    return;
  }
  if (event.target.closest("[data-view-reset]")) {
    ["text-large", "ui-large", "contrast", "rows-loose"].forEach((name) => setView(name, false));
    delete root.dataset.theme;
    syncView();
    syncTheme();
    try {
      localStorage.removeItem("cleaner-theme");
    } catch (error) { /* выбор — до перезагрузки */ }
    return;
  }
  const close = event.target.closest("[data-close-details]")?.closest("details");
  if (close) { close.open = false; close.querySelector("summary").focus(); return; }
  const button = event.target.closest("[data-view-toggle], [data-view-fold]");
  const name = button && (button.dataset.viewToggle || button.dataset.viewFold);
  if (name) { setView(name, !root.classList.contains(`view-${name}`)); return; }
  // Вкладка свёрнутого редактора разворачивает его: свёрнутым он показывает только их строку.
  if (event.target.closest(".composer [data-tab]") && root.classList.contains("view-composer-folded")) setView("composer-folded", false);
});
syncView();

// Вкладки: кнопки [data-tab], панели [data-tab-panel]; без JS видны все панели. data-tabs-remember — выбор
// этой страницы в sessionStorage. Клавиатура — по образцу WAI-ARIA Tabs (аудит 21.10.2026): в ряду вкладок одна остановка
// Tab — выбранная (roving tabindex), ←/→ — соседняя по кругу, Home/End — первая и последняя; вкладка и её панель
// связаны aria-controls / aria-labelledby. Связи ставит скрипт: без него вкладок нет, и связывать нечего.
document.querySelectorAll("[data-tabs]").forEach((container, number) => {
  const key = `tab:${window.location.pathname}`;
  const remember = "tabsRemember" in container.dataset;
  const tabs = [...container.querySelectorAll("[data-tab]")];
  const panels = [...container.querySelectorAll("[data-tab-panel]")];
  tabs.forEach((tab) => {
    const panel = panels.find((candidate) => candidate.dataset.tabPanel === tab.dataset.tab);
    tab.id = tab.id || `tab-${number}-${tab.dataset.tab}`;
    if (panel) {
      panel.id = panel.id || `tab-panel-${number}-${tab.dataset.tab}`;
      tab.setAttribute("aria-controls", panel.id);
      panel.setAttribute("aria-labelledby", tab.id);
    }
  });
  const show = (name) => {
    tabs.forEach((tab) => {
      tab.setAttribute("aria-selected", String(tab.dataset.tab === name));
      tab.tabIndex = tab.dataset.tab === name ? 0 : -1;
    });
    panels.forEach((panel) => panel.classList.toggle("on", panel.dataset.tabPanel === name));
  };
  const choose = (tab) => {
    show(tab.dataset.tab);
    if (remember) {
      try { sessionStorage.setItem(key, tab.dataset.tab); } catch (error) { /* не запомнится */ }
    }
  };
  tabs.forEach((tab) => tab.addEventListener("click", () => choose(tab)));
  container.querySelector('[role="tablist"]')?.addEventListener("keydown", (event) => {
    const at = tabs.indexOf(document.activeElement);
    if (at < 0) return;
    const next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    const tab = tabs[(next + tabs.length) % tabs.length];
    choose(tab);
    tab.focus();
  });
  const initial = tabs.find((tab) => tab.getAttribute("aria-selected") === "true") || tabs[0];
  if (initial) show(initial.dataset.tab);
  if (remember) {
    let saved = null;
    try { saved = sessionStorage.getItem(key); } catch (error) { /* как по умолчанию */ }
    if (tabs.some((tab) => tab.dataset.tab === saved)) show(saved);
  }
});

// Лента открывается там, где её читали перед перезагрузкой (reload выше; место возвращается один раз), иначе — на
// элементе из адреса (#item-… после ответа, отправки, вопроса локальной модели: браузер переходит к якорю при
// открытии, но не при перезагрузке), иначе — на последнем элементе.
document.querySelectorAll("[data-scroll-end]").forEach((feed) => {
  const { feed: saved, ...rest } = history.state || {};
  const item = document.getElementById(saved ? saved.item : window.location.hash.slice(1));
  if (item && feed.contains(item)) feed.scrollTop += item.getBoundingClientRect().top - feed.getBoundingClientRect().top + (saved ? saved.offset : 0);
  else feed.scrollTop = feed.scrollHeight;
  if (saved) history.replaceState(rest, "");
});

// main — туда же, где страницу читали перед перезагрузкой (reload выше), один раз. После вкладок: выбранная вкладка
// задаёт высоту страницы.
document.querySelectorAll("main").forEach((main) => {
  const { main: saved, ...rest } = history.state || {};
  if (saved === undefined) return;
  main.scrollTop = saved;
  history.replaceState(rest, "");
});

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
// run after an edit aligns insertions/deletions without a quadratic character diff.
document.querySelectorAll("[data-change-examples]").forEach((box) => {
  const button = box.querySelector("[data-next-change]");
  const examples = box.querySelectorAll("pre");
  const [before, after] = [...box.parentElement.querySelectorAll(":scope > pre")].map((pre) => pre.textContent);
  let left = 0, right = 0;
  function next() {
    while (left < before.length && before[left] === after[right]) { left++; right++; }
    if (left === before.length && right === after.length) return null;
    const positions = [left, right];
    const end = Math.min(before.length, left + 256);
    const candidate = after.slice(right, right + 256);
    for (; left + 12 <= end; left++) {
      const match = candidate.indexOf(before.slice(left, left + 12));
      if (match >= 0) { right += match; return positions; }
    }
    left = end;
    right += candidate.length;
    return positions;
  }
  next();
  let positions = next();
  button.hidden = !positions;
  button.addEventListener("click", () => {
    [before, after].forEach((text, i) => {
      const at = positions[i];
      examples[i].textContent = (at > 40 ? "…" : "") + text.slice(Math.max(0, at - 40), at + 100) +
        (at + 100 < text.length ? "…" : "");
    });
    positions = next();
    button.hidden = !positions;
  });
});

document.querySelectorAll("[data-try-label]").forEach((input) => {
  const update = () => {
    document.querySelector("[data-try-result]").textContent = input.value.split(input.dataset.tryLabel).join(input.dataset.value);
  };
  input.addEventListener("input", update);
  update();
});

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

// Фильтры таблицы по кодам в data-атрибутах строк (тип, кто нашёл); строки только скрываются.
document.querySelectorAll("[data-filter-table]").forEach((bar) => {
  const rows = [...document.getElementById(bar.dataset.filterTable).querySelectorAll("tbody tr[data-type]")];
  const count = bar.querySelector("[data-filter-count]");
  const apply = () => {
    const chosen = Object.fromEntries([...bar.querySelectorAll("[data-filter]")].map((control) => [control.dataset.filter, control.value]));
    let shown = 0;
    rows.forEach((row) => {
      row.hidden = Boolean((chosen.type && row.dataset.type !== chosen.type) || (chosen.source && !row.dataset.sources.split(" ").includes(chosen.source)));
      if (!row.hidden) shown += 1;
    });
    count.textContent = chosen.type || chosen.source ? uiText("Показаны {shown} из {count}", { shown, count: rows.length }) : "";
  };
  bar.addEventListener("change", apply);
  apply();
});


document.querySelectorAll("[data-system-theme]").forEach((label) => {
  const scheme = matchMedia("(prefers-color-scheme: dark)");
  const sync = () => { label.textContent = uiText(scheme.matches ? "Система · тёмная" : "Система · светлая"); };
  scheme.addEventListener("change", sync);
  sync();
});

document.querySelectorAll(".nav-toggle").forEach((button) => {
  const side = button.parentElement;
  function expand(on) {
    side.classList.toggle("expanded", on);
    button.setAttribute("aria-expanded", String(on));
    if (on && root.classList.contains("view-side-folded")) setView("side-folded", false);
  }
  button.addEventListener("click", () => expand(!side.classList.contains("expanded")));
  side.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && side.classList.contains("expanded")) {
      expand(false);
      button.focus();
    }
  });
  const narrow = matchMedia("(max-width: 640px)");
  narrow.addEventListener("change", () => expand(false));
  if (narrow.matches && side.querySelector("input[type=search]")?.value) expand(true);
});
document.querySelectorAll("[data-mode-link]").forEach((link) => {
  link.addEventListener("click", () => {
    const feed = document.querySelector("[data-scroll-end]");
    if (!feed) return;
    const top = feed.getBoundingClientRect().top;
    const active = [...feed.querySelectorAll("[id^=item-]")].find((item) => item.getBoundingClientRect().bottom > top);
    if (active) link.hash = active.id;
  });
});
if (window.location?.hash === "#files") document.querySelector('.composer [data-tab="file"]')?.click();

if (document.querySelector("[data-job-batches]")) {
  const shouldWait = () => document.hidden || leaving || editing() || document.activeElement?.closest("form");
  let polling = false;
  const timer = setInterval(async () => {
    if (polling || shouldWait()) return;
    polling = true;
    try {
      const response = await requestPage("/jobs", {cache: "no-store"});
      if (!response.ok) return;
      const next = new DOMParser().parseFromString(await response.text(), "text/html").querySelector("main");
      if (!next?.querySelector("[data-job-batches]")) { clearInterval(timer); return; }
      if (shouldWait()) return;
      document.querySelector("main").replaceChildren(...next.children);
    } catch { /* Retry when the page is visible. */ }
    finally { polling = false; }
  }, 4000);
}

document.querySelectorAll(".review-issues").forEach((bar) => {
  const entries = [];
  for (const selector of ["#original .blocked", "#sanitized .leak", "#original .opened", "[data-gap]", ".review-explanation .warn", "[data-review-hint]"]) {
    document.querySelectorAll(selector).forEach((node) => entries.push(node));
  }
  if (!entries.length) return;
  bar.hidden = false;
  let index = 0;
  function go(step) {
    index = (index + step + entries.length) % entries.length;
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
