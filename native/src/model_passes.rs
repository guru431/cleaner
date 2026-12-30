//! Model window deduplication and position mapping. The model and tokenizer
//! remain behind the application's serialized inference boundary.
use indexmap::IndexSet;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyFloat, PyInt, PyList, PyTuple},
};

use crate::policy;

type Obj<'py> = Bound<'py, PyAny>;
type List<'py> = Bound<'py, PyList>;
type Dict<'py> = Bound<'py, PyDict>;

type Windows = (Vec<String>, Vec<(usize, usize)>);

#[pyfunction]
fn unique_windows(py: Python<'_>, text: &str, offsets: Vec<(usize, usize)>) -> PyResult<Windows> {
    py.detach(|| {
        let bytes: Vec<_> = text
            .char_indices()
            .map(|(i, _)| i)
            .chain([text.len()])
            .collect();
        let mut unique = IndexSet::new();
        let mut order = Vec::with_capacity(offsets.len());
        for (start, end) in offsets {
            if end < start || end >= bytes.len() {
                return Err(PyValueError::new_err("invalid model window"));
            }
            let (index, _) = unique.insert_full(&text[bytes[start]..bytes[end]]);
            order.push((start, index));
        }
        Ok((unique.into_iter().map(str::to_owned).collect(), order))
    })
}

// Convert scores and offsets through the same numeric protocol as Python's
// int and float. Torch pipelines may supply numpy scalars rather than ints.
#[pyfunction]
fn model_entities<'py>(
    factory: &Obj<'py>,
    results: &List<'py>,
    order: Option<Vec<(i64, usize)>>,
) -> PyResult<List<'py>> {
    let py = factory.py();
    let int = py.get_type::<PyInt>();
    let float = py.get_type::<PyFloat>();
    let entities = PyList::empty(py);
    let convert = |rows: &Obj<'py>, offset: i64, category: &str| -> PyResult<()> {
        for row in rows.try_iter()? {
            let row = row?;
            let position = |key: &str| -> PyResult<i64> {
                int.call1((row.get_item(key)?,))?
                    .extract::<i64>()?
                    .checked_add(offset)
                    .ok_or_else(|| PyValueError::new_err("invalid model offset"))
            };
            entities.append(factory.call1((
                position("start")?,
                position("end")?,
                row.get_item(category)?.str()?,
                float.call1((row.get_item("score")?,))?,
            ))?)?;
        }
        Ok(())
    };
    if let Some(order) = order {
        for (start, index) in order {
            convert(&results.get_item(index)?, start, "label")?;
        }
    } else {
        convert(results, 0, "entity_group")?;
    }
    Ok(entities)
}

type Triple<'py> = (
    Bound<'py, PyTuple>,
    Bound<'py, PyTuple>,
    Bound<'py, PyTuple>,
);

#[pyfunction]
fn dictionary_key<'py>(ctx: &Obj<'py>, columns: &Dict<'py>) -> PyResult<Triple<'py>> {
    let py = ctx.py();
    let forms = PyList::empty(py);
    let modes = PyList::empty(py);
    let values = PyList::empty(py);
    let add = |value: &Obj<'py>, kind: &Obj<'py>| -> PyResult<()> {
        forms.append(value)?;
        let row = columns.as_any().get_item(kind)?;
        let row = row.cast::<PyTuple>()?;
        modes.append(row.get_item(0)?)?;
        values.append(row.get_item(1)?)
    };
    for entry in ctx.getattr("settings")?.getattr("always")?.try_iter()? {
        let entry = entry?;
        let kind = entry.getattr("type")?;
        add(&entry.getattr("value")?, &kind)?;
        for alias in entry.getattr("aliases")?.try_iter()? {
            add(&alias?, &kind)?;
        }
    }
    for pair in ctx.getattr("known")?.try_iter()? {
        let (form, kind) = pair?.extract::<(Obj<'py>, Obj<'py>)>()?;
        add(&form, &kind)?;
    }
    for row in ctx.getattr("manual")?.try_iter()? {
        let (form, kind, bounds) = row?.extract::<(Obj<'py>, Obj<'py>, Obj<'py>)>()?;
        forms.append(form)?;
        modes.append(bounds)?;
        values.append(columns.as_any().get_item(kind)?.get_item(2)?)?;
    }
    Ok((forms.to_tuple(), modes.to_tuple(), values.to_tuple()))
}

#[pyfunction]
fn split_config<'py>(
    state: &Obj<'py>,
    text: &Obj<'py>,
    spans: &List<'py>,
    hit: &Obj<'py>,
) -> PyResult<(List<'py>, List<'py>)> {
    let hits = PyList::empty(state.py());
    let pending = PyList::empty(state.py());
    let entities = state.getattr("entities")?;
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    for span in spans {
        let start = span.getattr("start")?.extract::<isize>()?;
        let end = span.getattr("end")?.extract::<isize>()?;
        let value = text.get_item(pyo3::types::PySlice::new(state.py(), start, end, 1))?;
        if let Some(token) = table.get_item(&value)?
            && token.getattr("kind")?.eq("label")?
            && entities
                .get_item(token.getattr("entity_id")?)?
                .getattr("type")?
                .eq("SECRET")?
        {
            hits.append(hit.call1((start, end, value, text))?)?;
        } else {
            pending.append(span)?;
        }
    }
    Ok((hits, pending))
}

type Detections<'py> = (List<'py>, List<'py>, List<'py>);

fn ranges(spans: &List<'_>) -> PyResult<Vec<(usize, usize)>> {
    spans
        .iter()
        .map(|s| Ok((s.getattr("start")?.extract()?, s.getattr("end")?.extract()?)))
        .collect()
}

// Before calling the second pass, verify that strict configuration values
// are covered. If it sees a formerly hidden NER candidate, restore that
// candidate to the final merge even when the second model returns nothing.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn model_passes<'py>(
    text: &Obj<'py>,
    state: &Obj<'py>,
    layers: &Obj<'py>,
    config: &List<'py>,
    splits: &List<'py>,
    context: &Obj<'py>,
    visible: &Obj<'py>,
    detect: &Obj<'py>,
    apply: &Obj<'py>,
    uncovered: &Obj<'py>,
) -> PyResult<Detections<'py>> {
    let py = text.py();
    let cached = layers.getattr("cached")?;
    let ner = layers.getattr("ner")?;
    let llm = layers.getattr("llm")?;
    let mut extra = if !cached.is_none() {
        py.get_type::<PyList>()
            .call1((&cached,))?
            .cast_into::<PyList>()?
    } else if !ner.is_none() {
        ner.call_method1("detect", (text, context.call0()?))?
            .cast_into::<PyList>()?
    } else {
        PyList::empty(py)
    };
    let required = ranges(config)?;
    let run = |hits: &List<'py>| -> PyResult<(List<'py>, List<'py>)> {
        let all = hits.get_slice(0, hits.len());
        all.call_method1("extend", (config,))?;
        all.call_method1("extend", (splits,))?;
        let (resolved, found) = detect.call1((all,))?.extract::<(List<'py>, List<'py>)>()?;
        if !required.is_empty() && !policy::covered(&required, &ranges(&resolved)?) {
            return Err(PyErr::from_value(uncovered.call0()?));
        }
        Ok((resolved, found))
    };
    if cached.is_none() && !llm.is_none() {
        let first = visible.call1((text, &extra))?.cast_into::<PyList>()?;
        let (resolved, found) = run(&first)?;
        let second = llm.call_method1("find", (text, apply.call1((text, &resolved))?, state))?;
        if !second.is_truthy()? && first.len() == extra.len() {
            return Ok((resolved, found, extra));
        }
        let all = extra.get_slice(0, extra.len());
        all.call_method1("extend", (second,))?;
        extra = all;
    }
    let (resolved, found) = run(&extra)?;
    Ok((resolved, found, extra))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(unique_windows, m)?)?;
    m.add_function(wrap_pyfunction!(model_entities, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_key, m)?)?;
    m.add_function(wrap_pyfunction!(split_config, m)?)?;
    m.add_function(wrap_pyfunction!(model_passes, m)?)?;
    Ok(())
}
