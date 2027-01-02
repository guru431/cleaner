//! Immutable records with native fields. Do not include password hashes,
//! session tokens or CSRF values in the Python representation.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};

macro_rules! record {
    ($name:ident, ($($signature:tt)*), $($field:ident: $ty:ty),+ $(,)?) => {
        #[derive(PartialEq, Eq, Hash)]
        #[pyclass(frozen, get_all, eq, hash, module = "cleaner.storage.repo")]
        pub(super) struct $name {
            $(pub(super) $field: $ty,)+
        }
        #[pymethods]
        impl $name {
            #[new]
            #[pyo3(signature=($($signature)*))]
            fn new($($field: $ty),+) -> Self {
                Self { $($field,)+ }
            }
        }
    };
}

record!(User, (id, login, password_hash, role, disabled, auth_source="local".to_owned()),
    id: String, login: String, password_hash: String, role: String,
    disabled: bool, auth_source: String);
record!(Session, (token_hash, user_id, csrf, last_seen_at, created_at=String::new()),
    token_hash: String, user_id: String, csrf: String, last_seen_at: String, created_at: String);
record!(StudioAccess, (subject, user_id, enabled, user_disabled=false),
    subject: String, user_id: Option<String>, enabled: bool, user_disabled: bool);
record!(StudioSession, (issuer, subject, checked_at, access_token_enc),
    issuer: String, subject: String, checked_at: String, access_token_enc: Vec<u8>);
record!(Conversation, (id, chat_id, key_id, session, first_seen, last_seen, requests),
    id: String, chat_id: String, key_id: String, session: String,
    first_seen: String, last_seen: String, requests: i64);

// JSON containers and EntityType values retain their Python identity.
// Compare them by value and preserve the original constructor field order.
macro_rules! row {
    ($name:ident, ($($signature:tt)*), $($field:ident: $ty:ty),+ $(,)?) => {
        #[pyclass(frozen, get_all, module = "cleaner.storage.repo")]
        pub(super) struct $name {
            $(pub(super) $field: $ty,)+
        }
        impl $name {
            fn fields<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
                ($(&self.$field,)+).into_pyobject(py)
            }
        }
        #[pymethods]
        impl $name {
            #[new]
            #[allow(clippy::too_many_arguments)]
            #[pyo3(signature=($($signature)*))]
            fn new($($field: $ty),+) -> Self {
                Self { $($field,)+ }
            }
            fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
                self.fields(py)?.eq(other.fields(py)?)
            }
            fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
                self.fields(py)?.hash()
            }
        }
    };
}

row!(DictionaryRow, (id, list, r#type, value, aliases, comment, inflect=false, created_at=String::new()),
    id: String, list: String, r#type: Option<Py<PyAny>>, value: String, aliases: Py<PyTuple>,
    comment: String, inflect: bool, created_at: String);
row!(PatternRow, (id, name, regex, r#type, enabled),
    id: String, name: String, regex: String, r#type: Py<PyAny>, enabled: bool);
row!(AuditRow, (id, ts, user_id, chat_id, event, details),
    id: i64, ts: String, user_id: Option<String>, chat_id: Option<String>, event: String, details: Py<PyDict>);
row!(GoldRow, (id, user_id, text, spans, created_at, metadata=Python::attach(|py| PyDict::new(py).unbind())),
    id: String, user_id: Option<String>, text: String, spans: Py<PyList>, created_at: String, metadata: Py<PyDict>);

/// Authorization metadata only. The bearer token and its hash are never
/// exposed in the returned record. A missing upstream grants no agent access.
#[pyclass(frozen, get_all, module = "cleaner.storage.repo")]
pub(super) struct ApiKey {
    pub(super) id: String,
    pub(super) user_id: String,
    pub(super) name: String,
    pub(super) tail: String,
    pub(super) disabled: bool,
    pub(super) created_at: String,
    pub(super) last_used_at: String,
    pub(super) upstream: Option<String>,
    pub(super) models: Py<PyTuple>,
    pub(super) layers: Py<PyDict>,
    pub(super) chat_id: Option<String>,
    pub(super) agent_epoch: i64,
    pub(super) hold_secrets: bool,
}

#[pymethods]
impl ApiKey {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(id, user_id, name, tail, disabled, created_at, last_used_at, upstream=None, models=None,
        layers=None, chat_id=None, agent_epoch=0, hold_secrets=true))]
    fn new(
        py: Python<'_>,
        id: String,
        user_id: String,
        name: String,
        tail: String,
        disabled: bool,
        created_at: String,
        last_used_at: String,
        upstream: Option<String>,
        models: Option<Py<PyTuple>>,
        layers: Option<Py<PyDict>>,
        chat_id: Option<String>,
        agent_epoch: i64,
        hold_secrets: bool,
    ) -> PyResult<Self> {
        let layers = match layers {
            Some(values) => values,
            None => super::key_layers(py)?.unbind(),
        };
        Ok(Self {
            id,
            user_id,
            name,
            tail,
            disabled,
            created_at,
            last_used_at,
            upstream,
            models: models.unwrap_or_else(|| PyTuple::empty(py).unbind()),
            layers,
            chat_id,
            agent_epoch,
            hold_secrets,
        })
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.id == other.id
            && self.user_id == other.user_id
            && self.name == other.name
            && self.tail == other.tail
            && self.disabled == other.disabled
            && self.created_at == other.created_at
            && self.last_used_at == other.last_used_at
            && self.upstream == other.upstream
            && self.chat_id == other.chat_id
            && self.agent_epoch == other.agent_epoch
            && self.hold_secrets == other.hold_secrets
            && self.models.bind(py).eq(other.models.bind(py))?
            && self.layers.bind(py).eq(other.layers.bind(py))?)
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        // The mutable layer map is excluded, as in the original Python type.
        (
            &self.id,
            &self.user_id,
            &self.name,
            &self.tail,
            self.disabled,
            &self.created_at,
            &self.last_used_at,
            &self.upstream,
            &self.models,
            &self.chat_id,
            self.agent_epoch,
            self.hold_secrets,
        )
            .into_pyobject(py)?
            .hash()
    }
}

#[derive(PartialEq, Eq, Hash)]
#[pyclass(frozen, get_all, eq, hash, module = "cleaner.storage.repo")]
pub(super) struct Chat {
    id: String,
    user_id: String,
    title: String,
    updated_at: String,
    kind: String,
    created_at: String,
}

#[pymethods]
impl Chat {
    #[new]
    #[pyo3(signature=(id, user_id, title, updated_at, kind="chat".to_owned(), created_at=String::new()))]
    pub(super) fn new(
        id: String,
        user_id: String,
        title: String,
        updated_at: String,
        kind: String,
        created_at: String,
    ) -> Self {
        Self {
            id,
            user_id,
            title,
            updated_at,
            kind,
            created_at,
        }
    }

    #[pyo3(signature=(title, kind=None))]
    fn with_title(&self, title: String, kind: Option<String>) -> Self {
        Self::new(
            self.id.clone(),
            self.user_id.clone(),
            title,
            self.updated_at.clone(),
            kind.unwrap_or_else(|| self.kind.clone()),
            self.created_at.clone(),
        )
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ApiKey>()?;
    m.add_class::<DictionaryRow>()?;
    m.add_class::<PatternRow>()?;
    m.add_class::<AuditRow>()?;
    m.add_class::<GoldRow>()?;
    m.add_class::<Chat>()?;
    m.add_class::<User>()?;
    m.add_class::<Session>()?;
    m.add_class::<StudioAccess>()?;
    m.add_class::<StudioSession>()?;
    m.add_class::<Conversation>()
}
