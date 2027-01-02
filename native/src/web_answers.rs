//! Browser and Studio answer streams. A live answer is an append-only
//! Unicode prefix. Only the new suffix goes through restoration, while
//! clients receive a complete replacement for the displayed prefix.
use super::{Obj, admin::http_error};
use crate::{storage::lock, text::space};
use indexmap::IndexMap;
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyDict, PySlice},
};

const QUEUE_TIMEOUT: &str = "Истекло время ожидания ответа в очереди. Проверьте состояние запроса.";

fn json<T: serde::Serialize + ?Sized>(text: &T) -> PyResult<String> {
    serde_json::to_string(text)
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("invalid stream value"))
}

fn done(
    status: &str,
    text: &str,
    raw: &str,
    counters: &IndexMap<String, i64>,
    error: Option<&str>,
) -> PyResult<String> {
    Ok(format!(
        "event: done\ndata: {{\"status\": {}, \"text\": {}, \"raw\": {}, \"counters\": {}, \"error\": {}}}\n\n",
        json(status)?,
        json(text)?,
        json(raw)?,
        json(counters)?,
        json(&error)?
    ))
}

#[pyclass(module = "_cleaner_core")]
struct AnswerEvents {
    #[pyo3(get)]
    waiting: bool,
    #[pyo3(get)]
    seen: usize,
    deadline: f64,
    api: bool,
    local: bool,
}

#[pymethods]
impl AnswerEvents {
    #[new]
    fn new(item: &Obj<'_>, api: bool, now: f64, wait: f64) -> PyResult<Self> {
        if item.is_none() || !item.getattr("kind")?.eq("answer")? {
            return Err(http_error(item.py(), 404, "Ответ не найден")?);
        }
        let source = item.getattr("source")?;
        let local = api && source.eq("local")?;
        if !local && !source.eq("api")? {
            return Err(http_error(item.py(), 404, "Ответ не найден")?);
        }
        Ok(Self {
            waiting: item.getattr("status")?.eq("queued")?,
            seen: 0,
            deadline: now + wait,
            api,
            local,
        })
    }
    fn should_poll(&self, now: f64) -> bool {
        self.waiting && (!self.api || now >= self.deadline)
    }

    fn queued(
        &mut self,
        status: Option<&str>,
        finished: bool,
        now: f64,
    ) -> PyResult<Option<(bool, String)>> {
        self.waiting = status == Some("queued");
        if self.api {
            return if self.waiting && now >= self.deadline {
                Ok(Some((true, self.failed(QUEUE_TIMEOUT)?)))
            } else {
                Ok(None)
            };
        }
        let event = match status {
            Some("running") => "started",
            Some("queued") if !finished && now >= self.deadline => "timeout",
            Some("queued") => return Ok(None),
            _ => "done",
        };
        Ok(Some((
            event != "started",
            format!("event: {event}\ndata: {{}}\n\n"),
        )))
    }

    fn push(&mut self, text: &Obj<'_>, restorer: &Obj<'_>) -> PyResult<String> {
        let end = text.len()?;
        let shown = if self.local {
            text.clone()
        } else {
            let part =
                text.get_item(PySlice::new(text.py(), self.seen as isize, end as isize, 1))?;
            restorer.call_method1("feed", (part,))?
        };
        let prefix = if self.api { "event: text\n" } else { "" };
        let frame = format!(
            "{prefix}data: {{\"text\": {}}}\n\n",
            json(shown.extract::<&str>()?)?
        );
        self.seen = end;
        Ok(frame)
    }
    fn failed(&self, message: &str) -> PyResult<String> {
        done("failed", "", "", &IndexMap::new(), Some(message))
    }
}

impl AnswerEvents {
    fn interrupted(&self, message: &str) -> PyResult<(Vec<String>, bool)> {
        let frame = if self.api {
            self.failed(message)?
        } else {
            "event: timeout\ndata: {}\n\n".into()
        };
        Ok((vec![frame], true))
    }

    // Final restoration uses the latest policies and chat snapshot. A
    // missing chat or failed restoration must not expose the raw response.
    fn finish<'py>(
        &self,
        answer: &Obj<'py>,
        restore: impl FnOnce(&Obj<'py>) -> PyResult<Obj<'py>>,
    ) -> PyResult<Option<String>> {
        if answer.is_none() {
            return self.failed("Ответ удалён").map(Some);
        }
        let status = answer.getattr("status")?.extract::<String>()?;
        if matches!(status.as_str(), "queued" | "running") {
            return Ok(None);
        }
        let raw = answer.getattr("original")?;
        let (shown, counters) = if self.local {
            (raw.clone(), IndexMap::new())
        } else {
            let restored = restore(&raw)?;
            (
                restored.getattr("text")?,
                restored.getattr("counters")?.extract()?,
            )
        };
        let error = answer.getattr("meta")?.call_method1("get", ("error", ""))?;
        done(
            &status,
            shown.extract()?,
            raw.extract()?,
            &counters,
            error.extract()?,
        )
        .map(Some)
    }
}

// One poll runs in a worker. ASGI checks for disconnection before each
// poll and controls backpressure between the returned frames.
#[pyclass(module = "_cleaner_core")]
struct AnswerSubscription {
    events: AnswerEvents,
    chat: String,
    item: String,
    live: Py<PyAny>,
    restorer: Py<PyAny>,
    restore: Option<Py<PyAny>>,
}

#[pymethods]
impl AnswerSubscription {
    #[new]
    fn new(
        state: &Obj<'_>,
        chat: String,
        item: String,
        now: f64,
        wait: f64,
        restorer: &Obj<'_>,
        restore: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let py = state.py();
        let repo = state.getattr("repo")?;
        let answer = repo.call_method1("item", (&chat, &item))?;
        let events = AnswerEvents::new(&answer, restore.is_some(), now, wait)?;
        let live = state
            .getattr("service")?
            .getattr("live")?
            .call_method1("get", (&item,))?;
        let current = match repo.call_method1("load_state", (&chat,)) {
            Err(error) if error.is_instance_of::<PyKeyError>(py) => {
                return Err(http_error(py, 404, "Ответ не найден")?);
            }
            other => other?.get_item(0)?,
        };
        let restorer = restorer.call1((current, repo.call_method0("settings")?))?;
        Ok(Self {
            events,
            chat,
            item,
            live: live.unbind(),
            restorer: restorer.unbind(),
            restore,
        })
    }

    fn poll(&mut self, state: &Obj<'_>, clock: &Obj<'_>) -> PyResult<(Vec<String>, bool)> {
        let py = state.py();
        let repo = state.getattr("repo")?;
        let mut frames = Vec::new();
        let events = &mut self.events;
        if self.live.is_none(py) {
            self.live = state
                .getattr("service")?
                .getattr("live")?
                .call_method1("get", (&self.item,))?
                .unbind();
        }
        let live = self.live.bind(py);
        let now = || clock.call0()?.extract::<f64>();
        if live.is_none() {
            // A worker can publish its buffer after the subscriber saw the row.
            let status = repo.call_method1("item_status", (&self.chat, &self.item))?;
            if status.eq("queued")? || status.eq("running")? {
                if now()? >= events.deadline {
                    return events.interrupted(QUEUE_TIMEOUT);
                }
                return Ok((vec![": keepalive\n\n".into()], false));
            }
        } else if live.hasattr("save_failed")? && live.getattr("save_failed")?.is_truthy()? {
            return events.interrupted("Не удалось сохранить состояние ответа");
        } else if events.should_poll(now()?) {
            let status = repo.call_method1("item_status", (&self.chat, &self.item))?;
            let finished = live.getattr("finished")?.is_truthy()?;
            if let Some((terminal, frame)) = events.queued(status.extract()?, finished, now()?)? {
                frames.push(frame);
                if terminal {
                    return Ok((frames, true));
                }
            }
        }
        const FAILED: &str = "Не удалось восстановить ответ";
        if !live.is_none() {
            let text = live.call_method0("text")?;
            if text.len()? > events.seen {
                match events.push(&text, self.restorer.bind(py)) {
                    Ok(frame) => frames.push(frame),
                    Err(error) if events.api && error.is_instance_of::<PyValueError>(py) => {
                        return Ok((vec![events.failed(FAILED)?], true));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if live.is_none() || live.getattr("finished")?.is_truthy()? {
            let Some(restore) = &self.restore else {
                frames.push("event: done\ndata: {}\n\n".into());
                return Ok((frames, true));
            };
            let final_item = repo.call_method1("item", (&self.chat, &self.item))?;
            let result = events.finish(&final_item, |text| {
                let (current, rules) = {
                    let _guard = lock(&repo)?;
                    (
                        repo.call_method1("load_state", (&self.chat,))?
                            .get_item(0)?,
                        repo.call_method0("settings")?,
                    )
                };
                restore.bind(py).call1((current, text, rules))
            });
            let frame = match result {
                Err(error) if error.is_instance_of::<PyKeyError>(py) => {
                    Some(events.failed("Ответ удалён")?)
                }
                Err(error)
                    if error.is_instance_of::<PyValueError>(py)
                        || error.matches(
                            py,
                            py.import("cleaner.storage.crypto")?
                                .getattr("CryptoError")?,
                        )? =>
                {
                    Some(events.failed(FAILED)?)
                }
                other => other?,
            };
            if let Some(frame) = frame {
                frames.push(frame);
                return Ok((frames, true));
            }
        }
        frames.push(": keepalive\n\n".into());
        Ok((frames, false))
    }
}

#[pyfunction]
pub(super) fn deletion_token(token: &str) -> bool {
    token.strip_prefix("sd1_").is_some_and(|s| {
        s.len() == 43
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    })
}

#[pyfunction]
fn new_api_chat(
    state: &Obj<'_>,
    body: &Obj<'_>,
    caller: &Obj<'_>,
    title_limit: usize,
) -> PyResult<String> {
    let repo = state.getattr("repo")?;
    let user = caller.getattr("user")?.getattr("id")?;
    let key = caller.getattr("key")?;
    let upstream = key.getattr("upstream")?;
    let layers = body.getattr("layers")?.cast_into::<PyDict>()?.copy()?;
    let kind = if upstream.eq("isolated")? {
        if let Some(value) = layers.get_item("llm")?
            && value.is_truthy()?
        {
            return Err(http_error(
                state.py(),
                403,
                "Изолированный ключ не разрешает вызов модели",
            )?);
        }
        layers.set_item("llm", false)?;
        format!("isolated:{}", key.getattr("id")?)
    } else if upstream.eq("client")? {
        "client".into()
    } else {
        "chat".into()
    };
    let raw = body.getattr("title")?;
    let mut title = raw
        .extract::<&str>()?
        .trim_matches(space)
        .chars()
        .take(title_limit)
        .collect::<String>();
    if title.is_empty() {
        let local = state
            .getattr("clock")?
            .call_method0("now")?
            .call_method1("astimezone", (state.getattr("tz")?,))?;
        title = local
            .call_method1("strftime", ("API %d.%m.%Y %H:%M",))?
            .extract()?;
    }
    let service = state.getattr("service")?;
    crate::storage::write(&repo, || {
        let id = repo.call_method1(
            "create_chat",
            (&user, title, body.getattr("label_style")?, kind),
        )?;
        for (name, enabled) in layers.iter() {
            service.call_method1("set_layer", (&id, &user, name, enabled))?;
        }
        let options = PyDict::new(state.py());
        options.set_item("via", "api")?;
        repo.call_method("audit", ("chat_created", user, &id), Some(&options))?;
        id.extract()
    })
}

#[pyfunction]
fn api_rule(
    service: &Obj<'_>,
    chat: &str,
    owner: &str,
    body: &Obj<'_>,
    entity_type: &Obj<'_>,
) -> PyResult<usize> {
    super::actions::service_result(
        service.py(),
        edit_rule(service, chat, owner, body, entity_type),
        422,
        super::actions::MISSING_CHAT,
    )
}

fn edit_rule(
    service: &Obj<'_>,
    chat: &str,
    owner: &str,
    body: &Obj<'_>,
    entity_type: &Obj<'_>,
) -> PyResult<usize> {
    let py = service.py();
    let value = body.getattr("value")?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("summary", true)?;
    let preview = if body.getattr("action")?.eq("mask")? {
        let kind = match entity_type.call1((body.getattr("type")?,)) {
            Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => {
                return Err(http_error(py, 422, "Неизвестный тип")?);
            }
            other => other?,
        };
        service.call_method(
            "mask_value",
            (chat, owner, body.getattr("item_id")?, value, kind),
            Some(&kwargs),
        )?
    } else {
        service.call_method("unmask", (chat, owner, vec![value]), Some(&kwargs))?
    };
    preview.getattr("texts")?.len()
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AnswerEvents>()?;
    m.add_class::<AnswerSubscription>()?;
    m.add_function(wrap_pyfunction!(deletion_token, m)?)?;
    m.add_function(wrap_pyfunction!(new_api_chat, m)?)?;
    m.add_function(wrap_pyfunction!(api_rule, m)?)
}
