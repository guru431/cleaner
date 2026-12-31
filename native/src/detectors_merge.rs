//! Apply chat policy while merging hits, then join consecutive name parts.
//! The live public suffix list is consulted only for a rule on a dotted name.
use super::{Input, Range, Words, composed::NameParts};
use crate::{
    annotations, entities,
    merge::{self, Finding, Merged},
};
use indexmap::IndexSet;

struct Open<'a> {
    values: &'a Words,
    addresses: Option<Words>,
    mapped: bool,
}

impl Open<'_> {
    fn contains(&mut self, raw: &str, kind: &str, whole: bool) -> bool {
        if self.values.is_empty() {
            return false;
        }
        let lower = raw.to_lowercase();
        if whole
            && kind == "IP"
            && let Some(key) = entities::ip_text(&lower, false, self.mapped)
        {
            let addresses = self.addresses.get_or_insert_with(|| {
                entities::addresses(self.values.iter().map(String::as_str), self.mapped)
            });
            if addresses.contains(&key)
                || key
                    .split_once('/')
                    .is_some_and(|(address, _)| addresses.contains(address))
            {
                return true;
            }
        }
        if matches!(kind, "HOST" | "DOMAIN") {
            self.values.contains(&entities::dotted(&lower))
        } else {
            self.values.contains(&lower)
        }
    }
}

// A rule on a complete component of a hostname should affect just that
// component. A stricter rule on any part of an email must cover the whole.
fn keep_name<E>(
    input: &Input<'_>,
    rows: &[Finding],
    indices: &[usize],
    (mut start, end): Range,
    names: &impl Fn(&str) -> Result<NameParts, E>,
) -> Result<Option<String>, E> {
    let group = || indices.iter().map(|&i| &rows[i]);
    let Some(name) = group().find(|row| {
        row.source != "manual"
            && matches!(row.kind.as_str(), "HOST" | "DOMAIN" | "EMAIL")
            && (row.start, row.end) == (start, end)
    }) else {
        return Ok(None);
    };
    let manual = || group().filter(|row| row.source == "manual");
    let Some(mut raw) = input.slice((start, end)) else {
        return Ok(None);
    };
    if name.kind == "EMAIL" {
        if manual().any(|row| row.strictness > name.strictness) {
            return Ok(None);
        }
        let Some((_, domain)) = raw.rsplit_once('@').or_else(|| raw.rsplit_once("%40")) else {
            return Ok(None);
        };
        raw = domain;
        start = end - domain.chars().count();
    }
    let dotted = entities::dotted(raw);
    if !dotted.contains('.') || !entities::valid_name(&dotted) {
        return Ok(None);
    }
    let (left, registrable) = names(&dotted)?;
    let mut edges = std::collections::HashSet::new();
    let mut labels = re!(r"[^.\\]+").find_iter(raw).map(|m| {
        let first = input.byte(start).unwrap();
        (
            input.position(first + m.start()),
            input.position(first + m.end()),
        )
    });
    edges.extend(labels.by_ref().take(left.len()));
    if !registrable.is_empty()
        && let Some((a, _)) = labels.next()
    {
        edges.insert((a, end));
    }
    Ok(manual()
        .all(|row| edges.contains(&(row.start, row.end)))
        .then(|| name.kind.clone()))
}

#[derive(Default)]
struct Span {
    start: usize,
    end: usize,
    kind: String,
    sources: IndexSet<String>,
    searchable: bool,
    forms: IndexSet<String>,
    ruled: Vec<(usize, usize, String)>,
    mail: bool,
    parted: bool,
    validated: bool,
}

impl Span {
    fn merged(input: &Input<'_>, rows: &[Finding], m: Merged) -> Option<Self> {
        let mut forms = IndexSet::new();
        for index in m.forms {
            let row = &rows[index];
            forms.insert(input.slice((row.start, row.end))?.to_owned());
        }
        Some(Self {
            start: m.start,
            end: m.end,
            kind: rows[m.selected].kind.clone(),
            sources: m
                .sources
                .into_iter()
                .map(|i| rows[i].source.clone())
                .collect(),
            searchable: m.searchable,
            forms,
            ruled: m
                .ruled
                .into_iter()
                .map(|i| (rows[i].start, rows[i].end, rows[i].kind.clone()))
                .collect(),
            mail: m.mail,
            parted: m.parted,
            validated: m.validated,
        })
    }

    fn join(input: &Input<'_>, spans: &[Span]) -> Option<Self> {
        let mut out = Self {
            start: spans.first()?.start,
            end: spans.last()?.end,
            kind: "PERSON".to_owned(),
            searchable: spans.iter().all(|s| s.searchable),
            ..Self::default()
        };
        for span in spans {
            out.sources.extend(span.sources.iter().cloned());
            if !out.searchable {
                if span.searchable {
                    out.forms
                        .insert(input.slice((span.start, span.end))?.to_owned());
                } else {
                    out.forms.extend(span.forms.iter().cloned());
                }
            }
        }
        Some(out)
    }
}

fn combine<E>(
    text: &str,
    rows: &[Finding],
    mut open: Open<'_>,
    limit: usize,
    names: impl Fn(&str) -> Result<NameParts, E>,
    invalid: impl Fn() -> E,
) -> Result<Vec<Span>, E> {
    if rows.is_empty() {
        return Ok(vec![]);
    }
    let input = Input::new(text);
    let merged = merge::merge(
        rows,
        |start, end, index, whole| {
            if open.values.is_empty() {
                return Ok(false);
            }
            let value = input.slice((start, end)).ok_or_else(&invalid)?;
            Ok(open.contains(value, &rows[index].kind, whole))
        },
        |group, start, end| keep_name(&input, rows, group, (start, end), &names),
    )?;
    let mut spans = merged
        .into_iter()
        .map(|m| Span::merged(&input, rows, m))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(&invalid)?;
    if !spans.iter().any(|s| s.kind == "PERSON") {
        return Ok(spans);
    }
    let mut parts = spans
        .iter()
        .map(|s| (s.start, s.end, s.kind == "PERSON"))
        .collect::<Vec<_>>();
    let groups = annotations::name_groups(text, &mut parts, limit).ok_or_else(&invalid)?;
    for (span, (start, end, _)) in spans.iter_mut().zip(parts) {
        span.start = start;
        span.end = end;
    }
    let mut out = Vec::with_capacity(groups.len());
    for (first, end, _, _) in groups {
        out.push(if first + 1 == end {
            std::mem::take(&mut spans[first])
        } else {
            Span::join(&input, &spans[first..end]).ok_or_else(&invalid)?
        });
    }
    Ok(out)
}

#[cfg(feature = "python")]
pub(super) fn register(m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    use super::invalid;
    use pyo3::{
        prelude::*,
        types::{PyDict, PyList, PyTuple},
    };
    use std::collections::HashMap;
    type Obj<'py> = Bound<'py, PyAny>;
    #[pyfunction]
    fn merge_findings<'py>(
        text: &str,
        spans: &Obj<'py>,
        ctx: &Obj<'py>,
        names: &Obj<'py>,
        limits: (usize, bool, HashMap<String, u8>),
        classes: (Obj<'py>, Obj<'py>),
    ) -> PyResult<Bound<'py, PyList>> {
        let py = spans.py();
        let (limit, mapped, strict) = limits;
        let (entity_type, merged) = classes;
        let settings = ctx.getattr("settings")?;
        let mut opened = settings.getattr("never")?.extract::<Words>()?;
        opened.extend(ctx.getattr("unmask")?.extract::<Words>()?);
        let open = Open {
            values: &opened,
            addresses: None,
            mapped,
        };
        let policies = settings.getattr("policies")?;
        let mut rows = vec![];
        for item in spans.try_iter()? {
            let hit = item?;
            let start = hit.getattr("start")?.extract::<isize>()?;
            let end = hit.getattr("end")?.extract::<isize>()?;
            if end <= start {
                continue;
            }
            let ty = hit.getattr("type")?;
            let policy = policies.call_method1("get", (&ty, "mask"))?;
            if policy.eq("off")? {
                continue;
            }
            let strictness = strict
                .get(policy.extract::<&str>()?)
                .copied()
                .unwrap_or_default();
            rows.push(Finding {
                start: usize::try_from(start).map_err(|_| invalid())?,
                end: usize::try_from(end).map_err(|_| invalid())?,
                kind: ty.extract()?,
                source: hit.getattr("source")?.extract()?,
                validated: hit.getattr("validated")?.is_truthy()?,
                searchable: hit.getattr("searchable")?.is_truthy()?,
                strictness,
            });
        }
        let output = combine(
            text,
            &rows,
            open,
            limit,
            |name| names.call1((name,))?.extract(),
            invalid,
        )?;
        let result = PyList::empty(py);
        for span in output {
            let mut ruled = vec![];
            for (a, b, kind) in span.ruled {
                ruled.push((a, b, entity_type.call1((kind,))?));
            }
            let kwargs = PyDict::new(py);
            if span.validated {
                kwargs.set_item("validated", true)?;
            }
            result.append(merged.call(
                (
                    span.start,
                    span.end,
                    entity_type.call1((span.kind,))?,
                    PyTuple::new(py, span.sources)?,
                    span.searchable,
                    PyTuple::new(py, span.forms)?,
                    PyTuple::new(py, ruled)?,
                    span.mail,
                    span.parted,
                ),
                Some(&kwargs),
            )?)?;
        }
        Ok(result)
    }
    m.add_function(wrap_pyfunction!(merge_findings, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_unicode_host_component_keeps_exact_bounds() {
        let text = r"🌿 узел\.отдел\.example";
        let len = text.chars().count();
        let hit = |end: usize, kind: &str, source: &str| Finding {
            start: 2,
            end,
            kind: kind.into(),
            source: source.into(),
            validated: false,
            searchable: true,
            strictness: 0,
        };
        let open = Open {
            values: &Words::new(),
            addresses: None,
            mapped: true,
        };
        let rows = [hit(len, "HOST", "infra"), hit(6, "TERM", "manual")];
        let merged = combine(
            text,
            &rows,
            open,
            4,
            |_| Ok((vec!["узел".into()], "отдел.example".into())),
            || (),
        )
        .unwrap();
        assert_eq!(merged[0].kind, "HOST");
        assert!(merged[0].ruled.is_empty());
        assert!(!merged[0].mail && !merged[0].parted && !merged[0].validated);
    }
}
