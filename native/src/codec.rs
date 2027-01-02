//! Persisted chat state.
//! Map iteration order is observable when two spellings have the same key.
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

type Map<T> = IndexMap<String, T>;
type Surrogate = (String, Option<String>, String);

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "python", derive(pyo3::FromPyObject))]
pub struct Entity {
    id: String,
    #[serde(rename = "type")]
    #[cfg_attr(feature = "python", pyo3(attribute("type")))]
    kind: String,
    number: i64,
    key: String,
    restore_value: String,
    origin: String,
    forms: Vec<String>,
    #[serde(default)]
    parts: Map<String>,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default)]
    restore_rank: i64,
}

fn anywhere() -> String {
    "none".into()
}

#[derive(Deserialize, Serialize)]
pub struct Rule(
    String,
    String,
    Option<String>,
    #[serde(default = "anywhere")] String,
);

#[derive(Deserialize, Serialize)]
pub struct State {
    chat_id: String,
    net_key: String,
    label_style: String,
    entities: Vec<Entity>,
    surrogates: Map<Surrogate>,
    issued: Map<String>,
    rules: Vec<Rule>,
    key_alias: Map<String>,
    #[serde(default)]
    reserved_names: BTreeSet<String>,
    foreign_labels: BTreeSet<String>,
    counters: Map<i64>,
    net6: Map<i64>,
    #[serde(default)]
    written: bool,
    #[serde(default)]
    surrogate_held: Option<Map<Option<Vec<String>>>>,
    #[serde(default)]
    person_splits: Map<Map<String>>,
}

impl State {
    pub fn decode(raw: &[u8]) -> Option<Self> {
        let mut state: Self = serde_json::from_slice(raw).ok()?;
        if state.rules.iter().any(|r| {
            !matches!(r.0.as_str(), "mask" | "unmask")
                || !matches!(r.3.as_str(), "none" | "strict" | "letters")
        }) {
            return None;
        }
        // Old chats didn't record nested holds. Unknown must keep all
        // blocking policies, unlike an explicitly empty list of holds.
        state
            .surrogate_held
            .get_or_insert_with(|| state.surrogates.keys().map(|k| (k.clone(), None)).collect());
        Some(state)
    }
    pub fn encode(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }
}

#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
pub(crate) use python::{encode_state, state_from_json, state_to_json};

#[cfg(feature = "python")]
mod python {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use pyo3::{
        exceptions::PyValueError,
        prelude::*,
        types::{PyBytes, PyDict, PyList, PyTuple},
    };
    use zeroize::Zeroize;

    fn invalid() -> PyErr {
        PyValueError::new_err("invalid Cleaner state")
    }

    #[pyfunction]
    pub(crate) fn state_to_json<'py>(
        py: Python<'py>,
        state: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &encode_state(state)?))
    }

    // Internal callers can seal, hash or compare the serialized state in
    // place. Only the public Python API and undo snapshots need PyBytes.
    pub(crate) fn encode_state(state: &Bound<'_, PyAny>) -> PyResult<zeroize::Zeroizing<Vec<u8>>> {
        let py = state.py();
        let entities = state
            .getattr("entities")?
            .cast_into::<PyDict>()?
            .values()
            .extract()?;
        let mut rules = Vec::new();
        for r in state.getattr("rules")?.try_iter()? {
            let rule = r?;
            rules.push(Rule(
                rule.getattr("action")?.extract()?,
                rule.getattr("value")?.extract()?,
                rule.getattr("type")?.extract()?,
                rule.getattr("bounds")?.extract()?,
            ));
        }
        let mut data = State {
            chat_id: state.getattr("chat_id")?.extract()?,
            net_key: STANDARD.encode(state.getattr("net_key")?.cast::<PyBytes>()?.as_bytes()),
            label_style: state.getattr("label_style")?.extract()?,
            entities,
            surrogates: state.getattr("surrogates")?.extract()?,
            issued: state.getattr("issued")?.extract()?,
            rules,
            key_alias: state.getattr("key_alias")?.extract()?,
            reserved_names: state.getattr("reserved_names")?.extract()?,
            foreign_labels: state.getattr("foreign_labels")?.extract()?,
            counters: state.getattr("counters")?.extract()?,
            net6: state.getattr("net6")?.extract()?,
            written: state.getattr("written")?.extract()?,
            surrogate_held: Some(state.getattr("surrogate_held")?.extract()?),
            person_splits: state.getattr("person_splits")?.extract()?,
        };
        let bytes = py.detach(|| data.encode());
        data.net_key.zeroize();
        bytes.map(zeroize::Zeroizing::new).map_err(|_| invalid())
    }

    #[pyfunction]
    pub(crate) fn state_from_json<'py>(py: Python<'py>, raw: &[u8]) -> PyResult<Bound<'py, PyAny>> {
        use pyo3::exceptions::{PyAttributeError, PyIndexError, PyKeyError, PyTypeError};
        let types = py.import("cleaner.core.types")?;
        build_state(py, raw, &types).map_err(|error| {
            if error.is_instance_of::<PyValueError>(py)
                || error.is_instance_of::<PyKeyError>(py)
                || error.is_instance_of::<PyTypeError>(py)
                || error.is_instance_of::<PyAttributeError>(py)
                || error.is_instance_of::<PyIndexError>(py)
            {
                PyValueError::new_err("Повреждено состояние чата: неверный формат данных")
            } else {
                error
            }
        })
    }

    fn build_state<'py>(
        py: Python<'py>,
        raw: &[u8],
        types: &Bound<'py, PyModule>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut data = py.detach(|| State::decode(raw)).ok_or_else(invalid)?;
        let kind = types.getattr("EntityType")?;
        let entity = types.getattr("Entity")?;
        let surrogate = types.getattr("Surrogate")?;
        let rule = types.getattr("ChatRule")?;
        let result = PyDict::new(py);
        result.set_item("chat_id", data.chat_id)?;
        let net_key =
            zeroize::Zeroizing::new(STANDARD.decode(&data.net_key).map_err(|_| invalid())?);
        result.set_item("net_key", PyBytes::new(py, &net_key))?;
        data.net_key.zeroize();
        result.set_item("label_style", data.label_style)?;
        let entities = PyDict::new(py);
        for e in data.entities {
            let obj = entity.call1((
                &e.id,
                kind.call1((e.kind,))?,
                e.number,
                e.key,
                e.restore_value,
                e.origin,
                e.forms,
                e.parts,
                e.words,
                e.restore_rank,
            ))?;
            entities.set_item(e.id, obj)?;
        }
        result.set_item("entities", entities)?;
        let slots = PyDict::new(py);
        for (text, slot) in data.surrogates {
            slots.set_item(text, surrogate.call1(slot)?)?;
        }
        result.set_item("surrogates", slots)?;
        result.set_item("issued", data.issued)?;
        let rules = PyList::empty(py);
        for Rule(action, value, ty, bounds) in data.rules {
            let ty = ty
                .filter(|s| !s.is_empty())
                .map(|name| kind.call1((name,)))
                .transpose()?;
            rules.append(rule.call1((action, value, ty, bounds))?)?;
        }
        result.set_item("rules", rules)?;
        result.set_item("key_alias", data.key_alias)?;
        result.set_item("reserved_names", data.reserved_names)?;
        result.set_item("foreign_labels", data.foreign_labels)?;
        result.set_item("counters", data.counters)?;
        result.set_item("net6", data.net6)?;
        result.set_item("written", data.written)?;
        let held = PyDict::new(py);
        for (text, types) in data.surrogate_held.ok_or_else(invalid)? {
            if let Some(types) = types {
                let values = types
                    .into_iter()
                    .map(|name| kind.call1((name,)))
                    .collect::<PyResult<Vec<_>>>()?;
                held.set_item(text, PyTuple::new(py, values)?)?;
            } else {
                held.set_item(text, py.None())?;
            }
        }
        result.set_item("surrogate_held", held)?;
        result.set_item("person_splits", data.person_splits)?;
        types.call_method("ChatState", (), Some(&result))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(state_to_json, m)?)?;
        m.add_function(wrap_pyfunction!(state_from_json, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_state_preserves_unknown_holds_and_order() {
        let raw = r#"{"chat_id":"c","net_key":"YQ==","label_style":"angle","entities":[],
            "surrogates":{"x":["2",null,"label"],"a":["1","abc","label"]},
            "issued":{},"rules":[["mask","Имя","PERSON"]],"key_alias":{},"foreign_labels":[],"counters":{},"net6":{}}"#;
        let s = State::decode(raw.as_bytes()).unwrap();
        assert_eq!(s.rules[0].3, "none");
        assert!(!s.written);
        assert!(s.surrogate_held.as_ref().unwrap()["x"].is_none());
        let again = State::decode(&s.encode().unwrap()).unwrap();
        assert_eq!(again.surrogates.get_index(0).unwrap().0, "x");
        assert!(State::decode(raw.replace("mask", "ignored").as_bytes()).is_none());
    }
}
