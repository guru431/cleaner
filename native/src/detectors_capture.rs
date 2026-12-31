//! Shared adapter for candidate expressions that require the host regex
//! engines (backreferences, possessive groups, variable lookbehind).
use super::{Range, invalid, secrets::Raw};
use pyo3::{prelude::*, types::PyIterator};

pub(super) type Obj<'py> = Bound<'py, PyAny>;

pub(super) fn matches<'py>(
    pattern: &Obj<'py>,
    text: &Obj<'py>,
) -> PyResult<Bound<'py, PyIterator>> {
    pattern.call_method1("finditer", (text,))?.try_iter()
}

pub(super) fn span(m: &Obj<'_>) -> PyResult<Range> {
    m.call_method0("span")?.extract()
}

pub(super) fn group(m: &Obj<'_>, name: &str) -> PyResult<Range> {
    m.call_method1("span", (name,))?.extract()
}

pub(super) fn first(m: &Obj<'_>, names: &[&str]) -> PyResult<Range> {
    for name in names {
        let (a, b) = m
            .call_method1("span", (*name,))?
            .extract::<(isize, isize)>()?;
        if a >= 0 && b >= a {
            return Ok((a as usize, b as usize));
        }
    }
    Err(invalid())
}

pub(super) fn secret(m: &Obj<'_>, groups: &Obj<'_>) -> PyResult<Raw> {
    for name in ["dq", "sq", "bare"] {
        if groups.contains(name)? {
            let (a, b) = m
                .call_method1("span", (name,))?
                .extract::<(isize, isize)>()?;
            if a >= 0 && b >= a {
                return Ok((a as usize, b as usize, name == "bare"));
            }
        }
    }
    Err(invalid())
}
