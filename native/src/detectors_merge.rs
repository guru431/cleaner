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

#[cfg_attr(
    feature = "python",
    pyo3::pyclass(frozen, eq, hash, module = "cleaner.core.detect.merge")
)]
#[derive(Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct MergedSpan {
    pub start: usize,
    pub end: usize,
    pub kind: String,
    pub sources: Vec<String>,
    pub searchable: bool,
    // Intersecting hits can form a chain longer than any searchable
    // spelling. Preserve the individual spellings when this happens.
    pub forms: Vec<String>,
    pub ruled: Vec<(usize, usize, String)>,
    pub mail: bool,
    pub parted: bool,
    pub follows: bool,
    pub precedes: bool,
    pub value: Option<String>,
    pub validated: bool,
}

#[cfg(feature = "python")]
use pyo3::{prelude::*, types::PyTuple};

#[cfg(feature = "python")]
#[pymethods]
impl MergedSpan {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(start, end, r#type, sources, searchable=true, forms=None, ruled=None, mail=false, parted=false, follows=false, precedes=false, value=None, validated=false))]
    fn new(
        start: usize,
        end: usize,
        r#type: String,
        sources: Vec<String>,
        searchable: bool,
        forms: Option<Vec<String>>,
        ruled: Option<Vec<(usize, usize, String)>>,
        mail: bool,
        parted: bool,
        follows: bool,
        precedes: bool,
        value: Option<String>,
        validated: bool,
    ) -> Self {
        Self {
            start,
            end,
            kind: r#type,
            sources,
            searchable,
            forms: forms.unwrap_or_default(),
            ruled: ruled.unwrap_or_default(),
            mail,
            parted,
            follows,
            precedes,
            value,
            validated,
        }
    }
    #[getter]
    fn start(&self) -> usize {
        self.start
    }
    #[getter]
    fn end(&self) -> usize {
        self.end
    }
    #[getter]
    fn r#type<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py.import("cleaner.core.types")?
            .call_method1("EntityType", (&self.kind,))
    }
    #[getter]
    fn sources<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, &self.sources)
    }
    #[getter]
    fn forms<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, &self.forms)
    }
    #[getter]
    fn ruled<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let entity = py.import("cleaner.core.types")?.getattr("EntityType")?;
        let rows = self
            .ruled
            .iter()
            .map(|(a, b, t)| Ok((*a, *b, entity.call1((t,))?)))
            .collect::<PyResult<Vec<_>>>()?;
        PyTuple::new(py, rows)
    }
    #[getter]
    fn searchable(&self) -> bool {
        self.searchable
    }
    #[getter]
    fn mail(&self) -> bool {
        self.mail
    }
    #[getter]
    fn parted(&self) -> bool {
        self.parted
    }
    #[getter]
    fn follows(&self) -> bool {
        self.follows
    }
    #[getter]
    fn precedes(&self) -> bool {
        self.precedes
    }
    #[getter]
    fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }
    #[getter]
    fn validated(&self) -> bool {
        self.validated
    }
}

impl MergedSpan {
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
                .collect::<IndexSet<_>>()
                .into_iter()
                .collect(),
            searchable: m.searchable,
            forms: forms.into_iter().collect(),
            ruled: m
                .ruled
                .into_iter()
                .map(|i| (rows[i].start, rows[i].end, rows[i].kind.clone()))
                .collect(),
            mail: m.mail,
            parted: m.parted,
            validated: m.validated,
            ..Self::default()
        })
    }

    fn join(input: &Input<'_>, spans: &[MergedSpan]) -> Option<Self> {
        let mut out = Self {
            start: spans.first()?.start,
            end: spans.last()?.end,
            kind: "PERSON".to_owned(),
            searchable: spans.iter().all(|s| s.searchable),
            ..Self::default()
        };
        let mut sources = IndexSet::new();
        let mut forms = IndexSet::new();
        for span in spans {
            sources.extend(span.sources.iter().cloned());
            if !out.searchable {
                if span.searchable {
                    forms.insert(input.slice((span.start, span.end))?.to_owned());
                } else {
                    forms.extend(span.forms.iter().cloned());
                }
            }
        }
        out.sources = sources.into_iter().collect();
        out.forms = forms.into_iter().collect();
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
) -> Result<Vec<MergedSpan>, E> {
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
        .map(|m| MergedSpan::merged(&input, rows, m))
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
            MergedSpan::join(&input, &spans[first..end]).ok_or_else(&invalid)?
        });
    }
    Ok(out)
}

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<MergedSpan>()?;
    m.add_function(wrap_pyfunction!(merge_findings, m)?)
}

#[cfg(feature = "python")]
#[pyfunction]
pub(crate) fn merge_findings(
    text: &str,
    spans: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyAny>,
) -> PyResult<Vec<MergedSpan>> {
    let py = spans.py();
    let mapped = py
        .import("cleaner.core.entities.netmap")?
        .getattr("MAPPED_DOTTED")?
        .extract()?;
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
        let item = item?;
        let hit = item.cast::<super::Span>()?.get();
        if hit.end <= hit.start {
            continue;
        }
        let ty = hit.r#type.bind(py);
        let policy = policies.call_method1("get", (ty, "mask"))?;
        if policy.eq("off")? {
            continue;
        }
        let strictness = crate::policy::rank(policy.extract()?);
        rows.push(Finding {
            start: hit.start,
            end: hit.end,
            kind: ty.extract()?,
            source: hit.source.clone(),
            validated: hit.validated,
            searchable: hit.searchable,
            strictness,
        });
    }
    let names = entities::NameParts::from_context(ctx)?;
    combine(
        text,
        &rows,
        open,
        annotations::NAME_WORDS,
        |name| names.split(name, false),
        super::invalid,
    )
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
