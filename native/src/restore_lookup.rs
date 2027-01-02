//! Borrow the current chat snapshot only while restoring one batch.
//! No originals are cached in the search index.
use crate::{entities::host_parts, restore::Value};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySlice},
};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;
type Parts = Vec<(Option<String>, String)>;

#[path = "restore_engine.rs"]
mod engine;
pub(crate) use engine::ChatAnswers;

pub struct Lookup<'py> {
    table: Dict<'py>,
    entities: Obj<'py>,
    issued: Obj<'py>,
    policies: Obj<'py>,
    nested: Dict<'py>,
    guarded: Obj<'py>,
    fixed_rank: i64,
}

impl<'py> Lookup<'py> {
    pub fn new(restorer: &Obj<'py>, fixed_rank: i64) -> PyResult<Self> {
        let state = restorer.getattr("state")?;
        Ok(Self {
            table: state.getattr("surrogates")?.cast_into::<PyDict>()?,
            entities: state.getattr("entities")?,
            issued: restorer.getattr("issued")?,
            policies: restorer.getattr("settings")?.getattr("policies")?,
            nested: restorer.getattr("_held_types")?.cast_into::<PyDict>()?,
            guarded: restorer.getattr("hold")?,
            fixed_rank,
        })
    }

    fn entity(&self, surrogate: &Obj<'py>) -> PyResult<Obj<'py>> {
        self.entities.get_item(surrogate.getattr("entity_id")?)
    }

    fn fixed(&self, entity: &Obj<'py>) -> PyResult<Option<String>> {
        if entity.getattr("restore_rank")?.eq(self.fixed_rank)? {
            let value = entity.getattr("restore_value")?.extract::<String>()?;
            return Ok((!value.is_empty()).then_some(value));
        }
        Ok(None)
    }

    fn hidden(&self, kind: &Obj<'_>) -> PyResult<bool> {
        self.policies.call_method1("get", (kind,))?.eq("hide")
    }

    fn parts(&self, key: &str, surrogate: &Obj<'py>) -> PyResult<Parts> {
        if surrogate.getattr("kind")?.eq("host")? && !self.issued.contains(key)? {
            let raw = surrogate.getattr("original")?;
            host_parts(
                &self.table,
                key,
                Some(raw.extract::<Option<&str>>()?.unwrap_or_default()),
            )
        } else {
            Ok(vec![])
        }
    }

    fn original(&self, surrogate: &Obj<'py>, owner: &Obj<'py>, parts: Parts) -> PyResult<String> {
        if !parts.is_empty() {
            let mut labels = Vec::with_capacity(parts.len());
            for (name, value) in parts {
                let fixed = if let Some(name) = name {
                    self.fixed(&self.entity(&self.table.as_any().get_item(name)?)?)?
                } else {
                    None
                };
                labels.push(fixed.unwrap_or(value));
            }
            Ok(labels.join("."))
        } else if let Some(original) = surrogate.getattr("original")?.extract::<Option<String>>()? {
            Ok(self.fixed(owner)?.unwrap_or(original))
        } else {
            owner.getattr("restore_value")?.extract()
        }
    }

    pub fn resolve(&self, key: &str, exact: bool, check_guard: bool) -> PyResult<Value> {
        let surrogate = self.table.as_any().get_item(key)?;
        let owner = self.entity(&surrogate)?;
        let kind = surrogate.getattr("kind")?.extract::<String>()?;
        let parts = if exact {
            self.parts(key, &surrogate)?
        } else {
            Vec::new()
        };
        let guard = check_guard && exact && self.guarded.is_truthy()?;
        let mut held = false;
        let mut kept = false;
        for name in std::iter::once(key).chain(parts.iter().filter_map(|(name, _)| name.as_deref()))
        {
            let entity = if name == key {
                owner.clone()
            } else {
                self.entity(&self.table.as_any().get_item(name)?)?
            };
            let own = entity.getattr("type")?;
            kept |= self.hidden(&own)?;
            held |= guard && self.guarded.contains(&own)?;
            if let Some(types) = self.nested.get_item(name)? {
                if types.is_none() {
                    // Unknown history from an older database is never released by the guard.
                    held |= guard;
                } else {
                    for nested in types.try_iter()? {
                        let nested = nested?;
                        kept |= self.hidden(&nested)?;
                        held |= guard && self.guarded.contains(nested)?;
                    }
                }
            }
        }
        let original = if held || kept {
            String::new()
        } else if !exact {
            owner.getattr("restore_value")?.extract()?
        } else {
            self.original(&surrogate, &owner, parts)?
        };
        Ok(Value {
            kind,
            ip: owner.getattr("type")?.eq("IP")?,
            original,
            kept,
            held,
        })
    }
}

// The same boundaries index both the restored answer and its raw spelling.
type Marked<'py> = (String, Bound<'py, PyList>, Bound<'py, PyList>);

#[pyclass(frozen, eq, hash, get_all, module = "cleaner.core.restore")]
#[derive(Clone, PartialEq, Eq, Hash)]
struct Segment {
    start: usize,
    end: usize,
    kind: String,
    r#type: Option<String>,
}

#[pymethods]
impl Segment {
    #[new]
    #[pyo3(signature=(start, end, kind, r#type=None))]
    fn new(start: usize, end: usize, kind: String, r#type: Option<String>) -> Self {
        Self {
            start,
            end,
            kind,
            r#type,
        }
    }
}

fn restored_text<'py>(
    pieces: Vec<crate::restore::Piece>,
    answer: &Obj<'py>,
    state: &Obj<'py>,
    raw: bool,
) -> PyResult<Marked<'py>> {
    let py = state.py();
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    let entities = state.getattr("entities")?.cast_into::<PyDict>()?;
    let (result, marks) = py.detach(|| crate::entities::marks::restore_marks(pieces, raw));
    let segments = PyList::empty(py);
    let sources = PyList::empty(py);
    for (offset, end, source, original_end, kind) in marks {
        let mut ty = None;
        if raw {
            let original =
                answer.get_item(PySlice::new(py, source as isize, original_end as isize, 1))?;
            if let Some(token) = table.get_item(original)?
                && let Some(entity) = entities.get_item(token.getattr("entity_id")?)?
            {
                ty = Some(entity.getattr("type")?.getattr("value")?.extract()?);
            }
            sources.append(Segment::new(source, original_end, kind.clone(), ty.clone()))?;
        }
        segments.append(Segment::new(offset, end, kind, ty))?;
    }
    Ok((result, segments, sources))
}

#[pyfunction]
fn join_restored(pieces: &Bound<'_, PyList>, max_bytes: Option<usize>) -> PyResult<String> {
    let mut out = String::new();
    for piece in pieces {
        let text = piece.get_item(0)?;
        let text = text.extract::<&str>()?;
        if max_bytes.is_some_and(|budget| out.len().saturating_add(text.len()) > budget) {
            return Err(PyErr::from_value(
                pieces
                    .py()
                    .import("cleaner.core.restore")?
                    .call_method1("RestoreLimit", ("response_expansion_limit",))?,
            ));
        }
        out.push_str(text);
    }
    Ok(out)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    engine::register(m)?;
    m.add_class::<Segment>()?;
    m.add_function(wrap_pyfunction!(join_restored, m)?)?;
    Ok(())
}
