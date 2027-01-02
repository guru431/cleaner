//! Confirmation, selection and completion of chat requests. The injected
//! transport owns the connection, the live buffer owns its cancellation signal.
use super::{Dict, List, Obj, flag, metadata, pending_answer, refused, replace, request_counts};
use pyo3::{
    class::{PyTraverseError, PyVisit},
    exceptions::{PyException, PyKeyError},
    prelude::*,
    types::PyDict,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Mutex,
};

const CONFLICT: &str = "conflict";

pub(super) fn chat_connection<'py>(repo: &Obj<'py>, chat: &str) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let py = repo.py();
    let (id, model): (Obj, Obj) = repo.call_method1("chat_provider", (chat,))?.extract()?;
    let provider = if id.is_truthy()? {
        repo.call_method1("provider", (id,))?
    } else {
        py.None().into_bound(py)
    };
    if provider.is_none() {
        return refused(py, "Выберите подключение и модель для этого чата", CONFLICT);
    }
    if !provider.getattr("enabled")?.is_truthy()? {
        let name = provider.getattr("name")?;
        return refused(
            py,
            &format!("Подключение «{name}» выключено администратором"),
            CONFLICT,
        );
    }
    if !provider.getattr("models")?.contains(&model)? {
        return refused(
            py,
            "Этой модели больше нет в подключении: выберите модель заново",
            CONFLICT,
        );
    }
    Ok((provider, model))
}

pub(super) fn chat_set_provider(
    repo: &Obj<'_>,
    chat: &str,
    provider: Option<&str>,
    model: &str,
) -> PyResult<()> {
    if let Some(id) = provider {
        let row = repo.call_method1("provider", (id,))?;
        if row.is_none()
            || !row.getattr("enabled")?.is_truthy()?
            || !row.getattr("models")?.contains(model)?
        {
            return refused(repo.py(), "Такого подключения или модели нет", CONFLICT);
        }
    }
    repo.call_method1(
        "set_chat_provider",
        (
            chat,
            provider,
            if provider.unwrap_or_default().is_empty() {
                ""
            } else {
                model
            },
        ),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn active_sender<'py>(
    service: &Obj<'py>,
    user_id: &str,
    key_id: Option<&str>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let key = if let Some(id) = key_id {
        repo.call_method1("api_key", (id,))?
    } else {
        py.None().into_bound(py)
    };
    let user = repo.call_method1("user", (user_id,))?;
    let invalid_key = key_id.is_some()
        && (key.is_none()
            || key.getattr("disabled")?.is_truthy()?
            || key.getattr("user_id")?.ne(user_id)?);
    if invalid_key
        || user.is_none()
        || user.getattr("disabled")?.is_truthy()?
        || (user.getattr("auth_source")?.eq("studio")?
            && !repo
                .call_method1(
                    "studio_key_enabled",
                    (user_id, service.getattr("studio_issuer")?),
                )?
                .is_truthy()?)
    {
        let message = if key_id.is_some() {
            "Ключ отключён: проверьте запрос ещё раз"
        } else {
            "Доступ к отправке отозван"
        };
        return refused(py, message, CONFLICT);
    }
    Ok(key)
}

#[pyfunction]
pub(super) fn check_queued_cloud(
    service: &Obj<'_>,
    user: &str,
    current: &Obj<'_>,
    binding: &Obj<'_>,
    model: &str,
    policies: &Dict<'_>,
) -> PyResult<()> {
    let py = service.py();
    let active = service
        .call_method1("_require_active_sender", (user,))
        .and_then(|_| current.call0());
    let (provider, selected): (Obj, Obj) = match active {
        Ok(pair) => pair.extract()?,
        Err(e)
            if e.value(py)
                .is_instance(&py.import("cleaner.service")?.getattr("SendRefused")?)? =>
        {
            return refused(
                py,
                "Подключение изменилось: проверьте запрос ещё раз",
                CONFLICT,
            );
        }
        Err(e) => return Err(e),
    };
    if provider.call_method0("binding")?.ne(binding)?
        || selected.ne(model)?
        || service
            .getattr("repo")?
            .call_method0("policies")?
            .ne(policies)?
    {
        return refused(
            py,
            "Подключение или политика типов изменились: проверьте запрос ещё раз",
            CONFLICT,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn chat_preview<'py>(
    service: &Obj<'py>,
    chat: &str,
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    provider: &Obj<'py>,
    model: &str,
    exclude: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let classes = py.import("cleaner.service")?;
    let (turns, seqs, mut skipped, candidates) = super::cloud_turns(service, chat, items, exclude)?;
    let mut excluded = BTreeSet::new();
    for &(seq, _, _) in &candidates {
        if exclude.contains(seq)? {
            excluded.insert(seq);
        }
    }
    let sequence = |index: &Obj<'_>| -> PyResult<usize> {
        seqs.get(index.extract::<usize>()?)
            .copied()
            .ok_or_else(|| pyo3::exceptions::PyIndexError::new_err("invalid turn index"))
    };
    let excluded: Vec<_> = excluded.into_iter().collect();
    let provider_id = if provider.is_none() {
        String::new()
    } else {
        provider.getattr("id")?.extract()?
    };
    let preview = py.get_type::<super::previews::Preview>();
    let pipeline = py.import("cleaner.core.pipeline")?;
    let outgoing = match pipeline.getattr("build_outgoing")?.call1((
        state,
        turns,
        settings,
        provider_id,
        model,
    )) {
        Err(err)
            if err
                .value(py)
                .is_instance(&pipeline.getattr("NotSendable")?)? =>
        {
            if excluded.is_empty() {
                return refused(py, &err.value(py).to_string(), CONFLICT);
            }
            skipped.sort_unstable();
            return preview.call1((
                py.None(),
                provider,
                skipped,
                candidates,
                excluded,
                "Последним в запросе должен быть вопрос: включите в запрос последний текст",
            ));
        }
        Err(err)
            if err
                .value(py)
                .is_instance(&classes.getattr("DetectorError")?)? =>
        {
            return refused(py, &err.value(py).to_string(), CONFLICT);
        }
        result => result?,
    };
    if !provider.is_none() {
        let binding = fields!(py, "connection_binding" => provider.call_method0("binding")?);
        outgoing.setattr("context", replace(&outgoing.getattr("context")?, &binding)?)?;
    }
    for number in outgoing.getattr("skipped")?.try_iter()? {
        skipped.push((sequence(&number?)?, "ответ до первого вопроса"));
    }
    skipped.sort_unstable();
    // The pipeline numbers the selected turns. Persist only the original
    // item sequence numbers, so reordering or excluding rows stays visible.
    let remap = |name| -> PyResult<Dict<'py>> {
        let result = PyDict::new(py);
        for (number, value) in outgoing.getattr(name)?.cast::<PyDict>()?.iter() {
            result.set_item(sequence(&number)?, value)?;
        }
        Ok(result)
    };
    let counts = remap("counts")?;
    let replacements = request_counts(items, exclude, Some(&counts))?
        .pop()
        .unwrap_or_default();
    let options = fields!(py, "in_request" => replacements, "elements" => remap("elements")?);
    preview.call(
        (outgoing, provider, skipped, candidates, excluded),
        Some(&options),
    )
}

pub(crate) fn answer<'py>(
    py: Python<'py>,
    id: &str,
    source: &str,
    status: &str,
    meta: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    let fields = fields!(py, "source" => source, "status" => status, "meta" => meta);
    py.import("cleaner.service")?
        .getattr("Item")?
        .call((id, 0, "answer", "", py.None()), Some(&fields))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub(super) fn chat_cloud_submission<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    provider: &Obj<'py>,
    model: &str,
    exclude: &Obj<'py>,
    digest: &str,
) -> PyResult<(Obj<'py>, Obj<'py>, Dict<'py>)> {
    let py = service.py();
    // An answer in flight is absent from the digest. Reject a second paid request.
    if pending_answer(items, Some("api"))? {
        return refused(
            py,
            "Предыдущий ответ облака ещё идёт: дождитесь его или остановите",
            CONFLICT,
        );
    }
    let preview = service.call_method1(
        "_build",
        (chat, state, items, settings, provider, model, exclude),
    )?;
    let outgoing = preview.getattr("outgoing")?;
    if outgoing.is_none() {
        return refused(py, preview.getattr("refused")?.extract()?, CONFLICT);
    }
    let context = outgoing.getattr("context")?;
    if context.call_method0("digest")?.ne(digest)? {
        return refused(
            py,
            "Запрос изменился после показа: проверьте его ещё раз",
            CONFLICT,
        );
    }
    if !outgoing.getattr("sendable")?.is_truthy()? {
        return refused(
            py,
            "В запросе найден оригинал или фрагмент запрещённого типа: отправка заблокирована",
            CONFLICT,
        );
    }
    let mut included = vec![];
    for seq in preview.getattr("elements")?.try_iter()? {
        included.push(seq?.extract::<usize>()?);
    }
    included.sort_unstable();
    let meta = fields!(py, "provider" => provider.getattr("name")?, "model" => model,
        "in_request" => preview.getattr("in_request")?, "included" => included);
    let status = if service.getattr("budget")?.is_none() {
        "running"
    } else {
        "queued"
    };
    let item = answer(py, id, "api", status, &meta)?;
    let mut chars = 0;
    for text in context.call_method0("texts")?.try_iter()? {
        chars += text?.len()?;
    }
    let sent = fields!(py, "provider" => provider.getattr("id")?, "model" => model,
        "messages" => context.getattr("messages")?.len()?, "chars" => chars, "excluded" => preview.getattr("excluded")?.len()?);
    Ok((item, preview, sent))
}

#[pyfunction]
fn local_digest(target: &Obj<'_>, messages: &Obj<'_>) -> PyResult<String> {
    let data = (target.getattr("url")?, target.getattr("model")?, messages);
    let text = target.py().import("json")?.call_method1("dumps", (data,))?;
    Ok(format!(
        "{:x}",
        Sha256::digest(text.extract::<&str>()?.as_bytes())
    ))
}

pub(super) fn local_selection<'py>(
    service: &Obj<'py>,
    target: &Obj<'py>,
    view: &Obj<'py>,
) -> PyResult<(String, List<'py>)> {
    let py = service.py();
    let seqs = pyo3::types::PyList::empty(py);
    let mut items = vec![];
    for entry in view.getattr("items")?.try_iter()? {
        items.push(entry?.getattr("item")?);
    }
    let args = (view.getattr("state")?, view.getattr("settings")?, items);
    let options = fields!(py, "seqs" => &seqs, "require_question" => false);
    let messages = service.call_method("_local_messages", args, Some(&options))?;
    Ok((local_digest(target, &messages)?, seqs))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn chat_local_submission<'py>(
    service: &Obj<'py>,
    id: &str,
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    target: &Obj<'py>,
    shown: Option<&str>,
) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let py = service.py();
    if pending_answer(items, Some("local"))? {
        return refused(py, super::LOCAL_PENDING, CONFLICT);
    }
    let messages = service.call_method1("_local_messages", (state, settings, items))?;
    if let Some(digest) = shown
        && local_digest(target, &messages)? != digest
    {
        return refused(py, super::CHANGED, CONFLICT);
    }
    Ok((
        answer(py, id, "local", "queued", &PyDict::new(py))?,
        messages,
    ))
}

#[pyclass(subclass)]
struct AnswerBuffer {
    text: String,
    size: usize,
    #[pyo3(get, set)]
    reason: String,
    #[pyo3(get, set)]
    finished: bool,
    #[pyo3(get)]
    save_failed: bool,
    cancel: Py<PyAny>,
    closer: Option<Py<PyAny>>,
}

#[pymethods]
impl AnswerBuffer {
    #[new]
    fn new(py: Python<'_>) -> PyResult<Self> {
        Ok(Self {
            text: String::new(),
            size: 0,
            reason: String::new(),
            finished: false,
            save_failed: false,
            cancel: py.import("threading")?.getattr("Event")?.call0()?.unbind(),
            closer: None,
        })
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.cancel)?;
        visit.call(&self.closer)
    }

    fn __clear__(&mut self) {
        self.closer = None;
    }

    #[getter]
    fn cancel(&self, py: Python<'_>) -> Py<PyAny> {
        self.cancel.clone_ref(py)
    }

    fn on_open(slf: &Bound<'_, Self>, closer: Py<PyAny>) -> PyResult<()> {
        let previous = slf.try_borrow_mut()?.closer.replace(closer);
        drop(previous);
        let cancel = slf.try_borrow()?.cancel(slf.py());
        if cancel.bind(slf.py()).call_method0("is_set")?.is_truthy()? {
            Self::_close(slf)?;
        }
        Ok(())
    }

    fn stop(slf: &Bound<'_, Self>, reason: String) -> PyResult<()> {
        let cancel = {
            let mut answer = slf.try_borrow_mut()?;
            if answer.reason.is_empty() {
                answer.reason = reason;
            }
            answer.cancel(slf.py())
        };
        cancel.bind(slf.py()).call_method0("set")?;
        Self::_close(slf)
    }

    fn _close(slf: &Bound<'_, Self>) -> PyResult<()> {
        // Never hold the buffer borrow while closing a socket. The adapter
        // can re-enter Python to read text accumulated before cancellation.
        let py = slf.py();
        let close = slf.try_borrow()?.closer.as_ref().map(|f| f.clone_ref(py));
        if let Some(close) = close
            && let Err(e) = close.call0(py)
            && !e.is_instance_of::<PyException>(py)
        {
            return Err(e);
        }
        Ok(())
    }

    fn append(&mut self, piece: &str) {
        self.size += piece.chars().count();
        self.text.push_str(piece);
    }

    fn append_limited(&mut self, piece: &str, limit: usize) -> bool {
        let available = limit.saturating_sub(self.size);
        let count = piece.chars().count();
        if count > available {
            let cut = piece.char_indices().nth(available).unwrap().0;
            self.size += available;
            self.text.push_str(&piece[..cut]);
            false
        } else {
            self.size += count;
            self.text.push_str(piece);
            true
        }
    }

    fn text(&self) -> &str {
        &self.text
    }
    fn size(&self) -> usize {
        self.size
    }
}

#[pyclass(subclass)]
struct LiveAnswers {
    active: Mutex<HashMap<String, Py<AnswerBuffer>>>,
}

#[pymethods]
impl LiveAnswers {
    #[new]
    fn new() -> Self {
        Self {
            active: Mutex::default(),
        }
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Ok(rows) = self.active.try_lock() {
            for entry in rows.values() {
                visit.call(entry)?;
            }
        }
        Ok(())
    }

    fn __clear__(&mut self) {
        self.active.get_mut().unwrap().clear();
    }

    fn start(&self, py: Python<'_>, item_id: &str) -> PyResult<Py<AnswerBuffer>> {
        if let Some(answer) = self.get(py, item_id) {
            return Ok(answer);
        }
        // Event construction calls Python, so another thread may register
        // this id before us. In that case keep the original cancellation.
        let fresh = Py::new(py, AnswerBuffer::new(py)?)?;
        let mut active = self.active.lock().unwrap();
        Ok(active
            .entry(item_id.to_owned())
            .or_insert_with(|| fresh.clone_ref(py))
            .clone_ref(py))
    }

    fn get(&self, py: Python<'_>, item_id: &str) -> Option<Py<AnswerBuffer>> {
        self.active
            .lock()
            .unwrap()
            .get(item_id)
            .map(|row| row.clone_ref(py))
    }

    fn finish(&self, py: Python<'_>, item_id: &str) -> PyResult<()> {
        let row = self.active.lock().unwrap().remove(item_id);
        if let Some(answer) = row {
            answer.bind(py).try_borrow_mut()?.finished = true;
        }
        Ok(())
    }

    fn fail_save(&self, py: Python<'_>, item_id: &str) -> PyResult<()> {
        let row = self.active.lock().unwrap().remove(item_id);
        if let Some(answer) = row {
            answer.bind(py).try_borrow_mut()?.save_failed = true;
        }
        Ok(())
    }

    fn cancel_all(&self, py: Python<'_>) -> PyResult<()> {
        let reason = "Служба остановлена во время ответа: сохранена полученная часть";
        let answers: Vec<_> = self
            .active
            .lock()
            .unwrap()
            .values()
            .map(|a| a.clone_ref(py))
            .collect();
        for answer in answers {
            AnswerBuffer::stop(answer.bind(py), reason.to_owned())?;
        }
        Ok(())
    }
}

// Readers can still own the buffer after removal. Only a persisted status
// or deletion allows them to report completion.
pub(super) fn publish_status(answers: &Obj<'_>, id: &str, status: PyResult<()>) -> PyResult<()> {
    if let Err(error) = status
        && !error.is_instance_of::<PyKeyError>(answers.py())
    {
        answers.call_method1("fail_save", (id,))?;
        return Err(error);
    }
    answers.call_method1("finish", (id,))?;
    Ok(())
}

#[pyfunction]
pub(super) fn read_answer<'py>(
    live: &Obj<'py>,
    stream: &Obj<'py>,
    limit: usize,
    outcome: &Dict<'py>,
    connection: &Obj<'py>,
) -> PyResult<(String, bool)> {
    let buffer = live.cast::<AnswerBuffer>()?;
    for piece in stream.try_iter()? {
        let piece = piece?;
        if !buffer
            .try_borrow_mut()?
            .append_limited(piece.extract()?, limit)
        {
            live.call_method1(
                "stop",
                (format!(
                    "Ответ длиннее {limit} знаков: дальше он не читается"
                ),),
            )?;
            break;
        }
    }
    if live
        .getattr("cancel")?
        .call_method0("is_set")?
        .is_truthy()?
    {
        let reason = live.getattr("reason")?;
        return Ok((
            if reason.is_truthy()? {
                reason.extract()?
            } else {
                "Остановлено".into()
            },
            false,
        ));
    }
    if flag(outcome, "incomplete")? {
        return Ok((outcome.as_any().get_item("incomplete")?.extract()?, true));
    }
    if !live
        .call_method0("text")?
        .call_method0("strip")?
        .is_truthy()?
    {
        return Ok(("Провайдер не вернул текст ответа".into(), true));
    }
    if flag(outcome, "truncated")? {
        return Ok((
            "Ответ обрезан пределом длины, заданным в подключении".into(),
            !connection.is_none() && connection.getattr("protocol")?.eq("responses")?,
        ));
    }
    Ok((String::new(), false))
}

#[pyfunction]
pub(super) fn chat_before_send<'py>(
    repo: &Obj<'py>,
    chat: &str,
    user: &str,
    live: &Obj<'py>,
    sent: Option<&Dict<'py>>,
    validate_cloud: Option<&Obj<'py>>,
    local_client: Option<&Obj<'py>>,
) -> PyResult<Option<Obj<'py>>> {
    if let Some(guard) = validate_cloud {
        guard.call0()?;
    }
    if live
        .getattr("cancel")?
        .call_method0("is_set")?
        .is_truthy()?
    {
        let reason = live.getattr("reason")?;
        return refused(
            repo.py(),
            if reason.is_truthy()? {
                reason.extract()?
            } else {
                "Остановлено"
            },
            CONFLICT,
        );
    }
    let client = local_client.map(|get| get.call0()).transpose()?;
    if let Some(sent) = sent {
        let event = if client.is_some() {
            "local_answer"
        } else {
            "cloud_send"
        };
        repo.call_method("audit", (event, user, chat), Some(sent))?;
    }
    Ok(client)
}

#[pyfunction]
pub(super) fn chat_stop_target<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
) -> PyResult<Obj<'py>> {
    let item = service.getattr("repo")?.call_method1("item", (chat, id))?;
    if item.is_none()
        || item.getattr("kind")?.ne("answer")?
        || !matches!(item.getattr("source")?.extract::<&str>()?, "api" | "local")
    {
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    let live = service.getattr("live")?.call_method1("get", (id,))?;
    if live.is_none() {
        if item.getattr("source")?.eq("local")?
            && matches!(
                item.getattr("status")?.extract::<&str>()?,
                "queued" | "running"
            )
        {
            return refused(
                service.py(),
                "Локальный ответ без потока нельзя остановить через этот запрос",
                CONFLICT,
            );
        }
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    Ok(live)
}

#[pyfunction]
pub(super) fn chat_delete_rows<'py>(
    repo: &Obj<'py>,
    id: &str,
    user: &str,
    via: Option<&str>,
    gold: bool,
    shown: Option<&str>,
    cleanup: Option<&str>,
) -> PyResult<Option<(Obj<'py>, usize)>> {
    let chat = repo.call_method1("chat", (id,))?;
    if chat.is_none() {
        return Ok(None);
    }
    if (via != Some("user_deleted") && chat.getattr("user_id")?.ne(user)?)
        || (cleanup.is_some()
            && repo
                .call_method1("studio_manual_owner", (id, cleanup))?
                .ne(user)?)
    {
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    let answers = repo.call_method1("running_answers", (id,))?;
    let count = repo.call_method(
        "remove_chat_rows",
        (id,),
        Some(&fields!(repo.py(), "gold" => gold, "shown" => shown)),
    )?;
    Ok(Some((answers, count.extract()?)))
}

#[pyfunction]
pub(super) fn finish_stream(
    repo: &Obj<'_>,
    chat: &str,
    id: &str,
    text: &Obj<'_>,
    error: &str,
    aborted: bool,
) -> PyResult<()> {
    let item = repo.call_method1("item", (chat, id))?;
    if !item.is_none() {
        let meta = metadata(&item, &["error", "aborted"])?;
        let status = if error.is_empty() {
            "done"
        } else {
            meta.set_item("error", error)?;
            if text.is_truthy()? {
                "partial"
            } else {
                "failed"
            }
        };
        if aborted && text.is_truthy()? {
            meta.set_item("aborted", true)?;
        }
        repo.call_method1("finish_answer", (chat, id, text, status, meta))?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn finish_local(
    repo: &Obj<'_>,
    chat: &str,
    id: &str,
    text: &Obj<'_>,
    truncated: &Obj<'_>,
) -> PyResult<()> {
    let meta = PyDict::new(repo.py());
    let status = if truncated.eq("content_filter")? {
        meta.set_item("error", "Ответ ограничен фильтром провайдера")?;
        meta.set_item("aborted", true)?;
        "partial"
    } else if truncated.is_truthy()? {
        meta.set_item("error", "Ответ обрезан пределом длины")?;
        "partial"
    } else {
        "done"
    };
    repo.call_method1("finish_answer", (chat, id, text, status, meta))?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AnswerBuffer>()?;
    m.add_class::<LiveAnswers>()?;
    m.add_function(wrap_pyfunction!(local_digest, m)?)?;
    m.add_function(wrap_pyfunction!(active_sender, m)?)?;
    m.add_function(wrap_pyfunction!(read_answer, m)?)?;
    Ok(())
}
