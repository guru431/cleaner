//! Conversation namespaces, chat ownership and rollover. The caller holds the
//! repository lock from selection through renewal to exclude concurrent pruning.
use super::access::reject;
use super::*;
use crate::ledger;
use indexmap::IndexMap;

// Keep only live, version-matching snapshots in the LRU. The repository
// revokes the shared lease when a chat is deleted, possibly before an
// outstanding request tries to put its snapshot back in the cache.
#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
pub(super) struct AgentStateCache(IndexMap<String, (i64, Py<PyAny>)>);

#[pymethods]
impl AgentStateCache {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __contains__(&self, chat: &str) -> bool {
        self.0.contains_key(chat)
    }

    pub(super) fn lookup(&mut self, py: Python<'_>, chat: &str, version: i64) -> Option<Py<PyAny>> {
        let (index, _, (saved, state)) = self.0.get_full(chat)?;
        if *saved != version {
            return None;
        }
        let state = state.clone_ref(py);
        self.0.move_index(index, self.0.len() - 1);
        Some(state)
    }

    pub(super) fn remember(
        &mut self,
        chat: String,
        version: i64,
        state: Option<Obj<'_>>,
        limit: usize,
    ) -> PyResult<()> {
        let Some(state) = state else {
            self.0.shift_remove(&chat);
            return Ok(());
        };
        let lease = state.getattr("cache_lease")?;
        if !lease.is_none() && lease.getattr("active")?.is_truthy()? {
            self.0.shift_remove(&chat);
            self.0.insert(chat, (version, state.unbind()));
            let count = self.0.len().saturating_sub(limit);
            self.0.drain(..count);
        }
        Ok(())
    }
}

fn conversation_digest(
    py: Python<'_>,
    secret: &[u8],
    key_id: &str,
    canonical: &[u8],
    session: &str,
    epoch: i64,
) -> String {
    let compute = || ledger::conversation(secret, key_id, canonical, session, epoch);
    let bytes = if canonical.len() > 4096 {
        py.detach(compute)
    } else {
        compute()
    };
    ledger::hex(bytes)
}

#[pyfunction]
#[pyo3(signature=(secret,key_id,first,*,session="",epoch=0))]
fn conversation_id(
    secret: &[u8],
    key_id: &str,
    first: &Obj<'_>,
    session: &str,
    epoch: i64,
) -> PyResult<String> {
    let canonical = Format::Ledger.encode(first)?;
    Ok(conversation_digest(
        first.py(),
        secret,
        key_id,
        &canonical,
        session,
        epoch,
    ))
}

#[pyfunction]
pub(super) fn agent_conversation(
    service: &Obj<'_>,
    call: &Obj<'_>,
    proto: &Obj<'_>,
    client_chat: Option<&str>,
) -> PyResult<(String, String)> {
    let py = call.py();
    let repo = service.getattr("repo")?;
    let key_id = call.getattr("key")?.getattr("id")?.extract::<String>()?;
    let secret = ledger::key(repo.getattr("global_key")?.extract()?, true);
    let headers = call.getattr("headers")?;
    let session_name = proto.getattr("session_header")?;
    let (identity, legacy_safe, first, epoch) = if let Some(chat) = client_chat {
        // Studio may edit or truncate the first user message on any turn.
        (chat.to_owned(), false, text(py, chat), 0)
    } else {
        let selected = wire::agent_session(
            proto.getattr("name")?.extract()?,
            &headers,
            session_name.extract()?,
        )?;
        let Some((id, legacy)) = selected else {
            return reject(
                service,
                call,
                None,
                400,
                "session",
                "неверный идентификатор разговора",
            );
        };
        let first = proto.call_method1("first_user", (call.getattr("body")?,))?;
        let epoch = repo
            .call_method1("api_key", (&key_id,))?
            .getattr("agent_epoch")?
            .extract()?;
        (id, legacy, first, epoch)
    };
    let canonical = Format::Ledger.encode(&first)?;
    let digest = |id: &str, epoch| conversation_digest(py, &secret, &key_id, &canonical, id, epoch);
    let mut conv = digest(&identity, epoch);
    if client_chat.is_some() || identity.is_empty() {
        return Ok((conv, String::new()));
    }
    // Older rows hashed only the first message. Adopt one only if the stored
    // client id matches. Explicit Cleaner ids and subagents never inherit it.
    if legacy_safe && repo.call_method1("conversation", (&conv,))?.is_none() {
        let prior = digest("", 0);
        let legacy = repo.call_method1("conversation", (&prior,))?;
        if !legacy.is_none() {
            let session = legacy.getattr("session")?;
            if session.is_truthy()?
                && (session.eq(headers.call_method1("get", (&session_name, ""))?)?
                    || session.eq(headers.call_method1("get", ("thread-id", ""))?)?)
            {
                conv = prior;
            }
        }
    }
    let display = format!("session:{}", &conv[..12]);
    Ok((conv, display))
}

#[pyfunction]
pub(super) fn agent_require_client(
    service: &Obj<'_>,
    call: &Obj<'_>,
    chat_id: &str,
) -> PyResult<()> {
    if !chat_id.is_empty() {
        let chat = service.getattr("repo")?.call_method1("chat", (chat_id,))?;
        if !chat.is_none()
            && chat.getattr("kind")?.eq("client")?
            && chat
                .getattr("user_id")?
                .eq(call.getattr("key")?.getattr("user_id")?)?
        {
            return Ok(());
        }
    }
    reject(
        service,
        call,
        None,
        404,
        "chat",
        "контекст Studio не найден",
    )
}

// SQLite timestamps without an offset use UTC. Preserve explicit offsets.
fn utc_if_naive(time: Obj<'_>) -> PyResult<Obj<'_>> {
    if !time.getattr("tzinfo")?.is_none() {
        return Ok(time);
    }
    let options = PyDict::new(time.py());
    options.set_item("tzinfo", time.py().import("datetime")?.getattr("UTC")?)?;
    time.call_method("replace", (), Some(&options))
}

#[pyfunction]
pub(super) fn agent_chat<'py>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    conversation: &str,
    session: &str,
    client_chat: Option<&str>,
    lifetime: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = call.py();
    let repo = service.getattr("repo")?;
    let key = call.getattr("key")?;
    let key_id = key.getattr("id")?;
    if let Some(chat) = client_chat {
        // Context may have been deleted during the DNS check.
        agent_require_client(service, call, chat)?;
        if repo
            .call_method1("conversation", (conversation,))?
            .is_none()
        {
            repo.call_method1("add_conversation", (conversation, chat, &key_id, ""))?;
        }
        repo.call_method1("touch_conversation", (conversation, ""))?;
        return Ok(text(py, chat));
    }
    let mut row = repo.call_method1("conversation", (conversation,))?;
    if row.is_none() {
        let mut current = repo
            .call_method1("api_key", (&key_id,))?
            .getattr("chat_id")?;
        let now = utc_if_naive(service.call_method0("_now")?)?;
        let fresh = if current.is_truthy()? {
            let chat = repo.call_method1("chat", (&current,))?;
            if !chat.is_none() && chat.getattr("kind")?.eq("agent")? {
                let created = now
                    .get_type()
                    .call_method1("fromisoformat", (chat.getattr("created_at")?,))?;
                now.sub(utc_if_naive(created)?)?.lt(lifetime)?
            } else {
                false
            }
        } else {
            false
        };
        if !fresh {
            let title = format!(
                "Агент: {}, {}",
                key.getattr("name")?,
                now.call_method1("strftime", ("%d.%m.%Y",))?
            );
            let owner = key.getattr("user_id")?;
            let options = PyDict::new(py);
            options.set_item("kind", "agent")?;
            current = repo.call_method("create_chat", (&owner, title), Some(&options))?;
            repo.call_method1("set_key_chat", (&key_id, &current))?;
            let audit = PyDict::new(py);
            audit.set_item("key", &key_id)?;
            repo.call_method(
                "audit",
                ("agent_chat_created", &owner, &current),
                Some(&audit),
            )?;
        }
        row = repo.call_method1("add_conversation", (conversation, current, key_id, session))?;
    }
    repo.call_method1("touch_conversation", (conversation, session))?;
    row.getattr("chat_id")
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentStateCache>()?;
    export!(
        m,
        conversation_id,
        agent_conversation,
        agent_chat,
        agent_require_client
    );
    Ok(())
}
