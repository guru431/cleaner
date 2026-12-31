//! Fingerprints use immutable columns taken while the GIL is held. A tail
//! index is allowed only if the entire immutable base is still a prefix.
//! Dictionary entries must follow every chat spelling, so force a full
//! rebuild when a dictionary is present and the chat changes.
use super::Obj;
use pyo3::{
    prelude::*,
    types::{PyFrozenSet, PyList, PyString, PyTuple},
};

type Tuple<'py> = Bound<'py, PyTuple>;

#[pyfunction]
fn leak_snapshot<'py>(
    state: &Obj<'py>,
    settings: &Obj<'py>,
    opened: &Obj<'py>,
) -> PyResult<Tuple<'py>> {
    let py = state.py();
    let ids = PyList::empty(py);
    let kinds = PyList::empty(py);
    let forms = PyList::empty(py);
    for (_, entity) in state
        .getattr("entities")?
        .cast::<pyo3::types::PyDict>()?
        .iter()
    {
        ids.append(entity.getattr(pyo3::intern!(py, "id"))?)?;
        kinds.append(entity.getattr(pyo3::intern!(py, "type"))?)?;
        let variants = entity.getattr(pyo3::intern!(py, "forms"))?;
        let variants = variants.cast::<PyList>()?;
        if variants.len() == 1 {
            forms.append(variants.get_item(0)?)?;
        } else {
            forms.append(variants.to_tuple())?;
        }
    }
    let columns = PyTuple::new(py, [ids.to_tuple(), kinds.to_tuple(), forms.to_tuple()])?;
    let mut disabled = vec![];
    for pair in settings
        .getattr("policies")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = pair?;
        if pair.get_item(1)?.eq("off")? {
            disabled.push(pair.get_item(0)?);
        }
    }
    let always = py
        .get_type::<PyTuple>()
        .call1((settings.getattr("always")?,))?;
    PyTuple::new(
        py,
        [
            columns.into_any(),
            always,
            PyFrozenSet::new(py, disabled)?.into_any(),
            opened.clone(),
        ],
    )
}

fn unchanged_base(current: &Tuple<'_>, prior: &Tuple<'_>, size: usize) -> PyResult<bool> {
    for (a, b) in current.iter().zip(prior.iter()) {
        if !a
            .cast::<PyTuple>()?
            .get_slice(0, size)
            .eq(b.cast::<PyTuple>()?.get_slice(0, size))?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

type Cache<'py> = (Tuple<'py>, Obj<'py>);

#[pyfunction]
fn leak_update<'py>(
    current: &Tuple<'py>,
    cached: Option<Cache<'py>>,
    build: &Obj<'py>,
) -> PyResult<(Obj<'py>, bool)> {
    let py = current.py();
    let columns = current.get_item(0)?.cast_into::<PyTuple>()?;
    let always = current.get_item(1)?;
    let disabled = current.get_item(2)?;
    let opened = current.get_item(3)?;
    let (ids, kinds, forms) = columns.extract::<(Tuple<'py>, Tuple<'py>, Tuple<'py>)>()?;
    let mut start = 0;
    let mut factory = build.clone();
    if let Some((prior, index)) = cached
        && prior.get_slice(1, 4).eq(current.get_slice(1, 4))?
    {
        let before = prior.get_item(0)?.cast_into::<PyTuple>()?;
        if columns.eq(&before)? {
            return Ok((index, true));
        }
        let base = index.getattr("base_size")?.extract::<usize>()?;
        if !always.is_truthy()?
            && base < ids.len()
            && ids.len() <= base.saturating_mul(2)
            && unchanged_base(&columns, &before, base)?
        {
            start = base;
            factory = index.getattr("extended")?;
        }
    }
    let rows = PyList::empty(py);
    for i in start..ids.len() {
        let value = forms.get_item(i)?;
        let variants = if value.is_instance_of::<PyString>() {
            PyTuple::new(py, [value])?.into_any()
        } else {
            value
        };
        rows.append((ids.get_item(i)?, kinds.get_item(i)?, variants))?;
    }
    for entry in always.try_iter()? {
        let entry = entry?;
        let words = PyList::new(py, [entry.getattr("value")?])?;
        words.call_method1("extend", (entry.getattr("aliases")?,))?;
        rows.append((py.None(), entry.getattr("type")?, words))?;
    }
    Ok((factory.call1((opened, rows, disabled))?, false))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(leak_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(leak_update, m)?)?;
    Ok(())
}
