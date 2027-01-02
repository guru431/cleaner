//! Split a merged email, host or DN around already issued replacements.
//! A split that could weaken the enclosing email policy is rejected.
use super::{Input, Range, Words};
use crate::{
    entities::dotted,
    text::{normalize, word},
};
use std::collections::HashMap;

pub type Rule = (usize, usize, String);
pub type Source = (usize, usize, String, Vec<Rule>, bool, bool);
pub type Part = (usize, usize, usize, String, bool, bool, bool, bool);
pub type NameParts = (Vec<String>, String);

pub struct Policies {
    pub strictness: HashMap<String, u8>,
    pub retyped: HashMap<String, String>,
    pub mailboxes: Words,
    pub generic: Words,
    pub block: u8,
}

impl Policies {
    fn rank(&self, kind: &str) -> u8 {
        self.strictness.get(kind).copied().unwrap_or_default()
    }

    fn rank_part(&self, value: &str, kind: &str) -> u8 {
        self.retyped
            .get(&normalize(value))
            .map_or(self.rank(kind), |t| self.rank(t).max(self.rank(kind)))
    }
}

struct Scan<'a> {
    input: Input<'a>,
    ranges: &'a [Range],
    policy: &'a Policies,
}

impl Scan<'_> {
    fn place(&self, (start, end): Range, kind: &str) -> Option<(bool, bool)> {
        if !matches!(kind, "HOST" | "DOMAIN") {
            return Some((false, false));
        }
        let gap = re!(r"^\\{0,2}\.")
            .find(self.input.after(end)?)
            .map_or(0, |m| m.end());
        let next = self.ranges.partition_point(|r| r.0 < end + gap);
        let precedes = gap > 0 && self.ranges.get(next).is_some_and(|r| r.0 == end + gap);
        let before = self.input.slice((start.saturating_sub(3), start))?;
        let lead = re!(r"\\{0,2}\.\n?$")
            .find(before)
            .map_or(0, |m| m.as_str().len());
        let prev = self.ranges.partition_point(|r| r.0 < start - lead);
        let follows = lead > 0 && prev > 0 && self.ranges[prev - 1].1 == start - lead;
        if precedes || follows {
            let value = dotted(&self.input.slice((start, end))?.to_lowercase());
            if (precedes || !value.contains('.'))
                && value
                    .split('.')
                    .all(|label| self.policy.generic.contains(label))
            {
                return None;
            }
        }
        Some((follows, precedes))
    }

    fn piece<E>(
        &self,
        source: &Source,
        (a, b): Range,
        known: &impl Fn(&str) -> Result<bool, E>,
    ) -> Result<Option<Rule>, E> {
        let separators = |c| ".@,=\\/:;\"' \t\r\n".contains(c);
        let raw = self.input.slice((a, b)).unwrap();
        let value = raw.trim_matches(separators);
        if !value.chars().any(word) {
            return Ok(None);
        }
        let start = a + raw.chars().take_while(|&c| separators(c)).count();
        let end = start + value.chars().count();
        // On ties preserve the first rule, as in the original stable merge.
        let rule = source
            .3
            .iter()
            .rev()
            .filter(|(left, right, _)| start < *right && *left < end)
            .max_by_key(|r| self.policy.rank(&r.2));
        let kind = if let Some((_, _, kind)) = rule {
            kind.as_str()
        } else if source.2 == "DN" {
            if !value.contains('=') {
                return Ok(None);
            }
            "DN"
        } else if (source.2 == "EMAIL" || source.4)
            && !self.input.slice((source.0, start)).unwrap().contains('@')
            && !self.input.slice((source.0, start)).unwrap().contains("%40")
        {
            if self.policy.mailboxes.contains(&value.to_lowercase()) {
                return Ok(None);
            }
            "ACCOUNT"
        } else {
            if known(value)? {
                return Ok(None);
            }
            "HOST"
        };
        Ok(Some((start, end, kind.to_owned())))
    }

    fn holds<E>(
        &self,
        parts: &[Part],
        names: &impl Fn(&str, bool) -> Result<NameParts, E>,
    ) -> Result<bool, E> {
        let mut weakest = u8::MAX;
        let mut strongest = 0;
        let mut hold = |n: u8| {
            weakest = weakest.min(n);
            strongest = strongest.max(n);
        };
        for (_, a, b, kind, _, precedes, _, _) in parts {
            if kind != "HOST" {
                hold(self.policy.rank(kind));
            } else {
                let (left, domain) =
                    names(&dotted(self.input.slice((*a, *b)).unwrap()), *precedes)?;
                for name in left {
                    hold(self.policy.rank_part(&name, "HOST"));
                }
                if !domain.is_empty() {
                    hold(self.policy.rank_part(&domain, "DOMAIN"));
                }
            }
        }
        Ok(weakest >= self.policy.rank("EMAIL") || strongest == self.policy.block)
    }
}

pub fn outside<E>(
    text: &str,
    spans: &[Source],
    ranges: &[Range],
    policy: &Policies,
    known: impl Fn(&str) -> Result<bool, E>,
    names: impl Fn(&str, bool) -> Result<NameParts, E>,
    invalid: impl Fn() -> E,
) -> Result<Vec<Part>, E> {
    let scan = Scan {
        input: Input::new(text),
        ranges,
        policy,
    };
    if !ranges.is_sorted()
        || ranges
            .iter()
            .any(|&(a, b)| a >= b || scan.input.byte(b).is_none())
    {
        return Err(invalid());
    }
    let mut out = vec![];
    for (index, source @ &(a, b, ref kind, ref rules, mail, parted)) in spans.iter().enumerate() {
        let raw = scan.input.slice((a, b)).ok_or_else(&invalid)?;
        let whole = |follows, precedes, restore| {
            (index, a, b, kind.clone(), follows, precedes, false, restore)
        };
        let pivot = ranges.partition_point(|r| r.0 <= a);
        if pivot > 0 && ranges[pivot - 1].1 >= b {
            continue;
        }
        let first = if pivot > 0 && ranges[pivot - 1].1 > a {
            pivot - 1
        } else {
            pivot
        };
        let last = first + ranges[first..].partition_point(|r| r.0 < b);
        if first == last && !parted {
            if let Some((left, right)) = scan.place((a, b), kind) {
                out.push(whole(left, right, false));
            }
            continue;
        }
        if rules.is_empty() {
            match kind.as_str() {
                "IP" | "MAC" | "SID" => continue,
                "EMAIL" | "HOST" | "DOMAIN" | "DN" => {}
                _ => {
                    out.push(whole(false, false, false));
                    continue;
                }
            }
        }
        let mut bounds = ranges[first..last].to_vec();
        let sign = if kind == "EMAIL" || mail {
            raw.find('@')
                .map(|i| (i, 1))
                .or_else(|| raw.find("%40").map(|i| (i, 3)))
        } else {
            None
        };
        if let Some((i, len)) = sign {
            let at = a + raw[..i].chars().count();
            bounds.push((at, at + len));
            bounds.sort_unstable();
        }
        let position = out.len();
        let mut cursor = a;
        for (start, end) in bounds.into_iter().chain([(b, b)]) {
            if start > cursor
                && let Some((left, right, kind)) =
                    scan.piece(source, (cursor, start.min(b)), &known)?
                && let Some((follows, precedes)) = scan.place((left, right), &kind)
            {
                out.push((index, left, right, kind, follows, precedes, true, false));
            }
            cursor = cursor.max(end);
        }
        if sign.is_some() && position < out.len() && !scan.holds(&out[position..], &names)? {
            out.truncate(position);
            out.push(whole(false, false, true));
        }
    }
    Ok(out)
}

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
use super::{MergedSpan, capture::Obj};

#[cfg(feature = "python")]
#[pyfunction]
fn outside_spans(
    text: &Obj<'_>,
    spans: &Bound<'_, pyo3::types::PyList>,
    ranges: Vec<Range>,
    ctx: &Obj<'_>,
    originals: &Obj<'_>,
) -> PyResult<Vec<MergedSpan>> {
    let values = spans
        .iter()
        .map(|s| Ok(s.cast::<MergedSpan>()?.get().clone()))
        .collect::<PyResult<Vec<_>>>()?;
    compose(text, &values, &ranges, ctx, originals)
}

#[cfg(feature = "python")]
pub(crate) fn compose(
    source: &Obj<'_>,
    spans: &[MergedSpan],
    ranges: &[Range],
    ctx: &Obj<'_>,
    originals: &Obj<'_>,
) -> PyResult<Vec<MergedSpan>> {
    let py = source.py();
    let names = crate::entities::NameParts::from_context(ctx)?;
    let known = py
        .import("cleaner.core.detect.infra")?
        .getattr("well_known")?;
    let mut strictness = HashMap::new();
    for row in ctx
        .getattr("settings")?
        .getattr("policies")?
        .call_method0("items")?
        .try_iter()?
    {
        let row = row?;
        let rank = crate::policy::rank(row.get_item(1)?.extract()?);
        strictness.insert(row.get_item(0)?.extract()?, rank);
    }
    let mut retyped = HashMap::new();
    for row in ctx.getattr("manual")?.try_iter()? {
        let row = row?;
        if let Some(ty) = row.get_item(1)?.extract::<Option<String>>()?
            && !matches!(ty.as_str(), "HOST" | "DOMAIN")
        {
            retyped.insert(normalize(row.get_item(0)?.extract()?), ty);
        }
    }
    let builtin = ctx.getattr("builtin")?;
    let mut mailboxes = builtin.getattr("builtin_accounts")?.extract::<Words>()?;
    // Service mailboxes next to an issued domain do not identify a person.
    mailboxes.extend(
        [
            "postmaster",
            "hostmaster",
            "webmaster",
            "abuse",
            "noc",
            "security",
            "info",
            "marketing",
            "sales",
            "support",
            "noreply",
            "no-reply",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    let policy = Policies {
        strictness,
        retyped,
        mailboxes,
        generic: builtin.getattr("generic_labels")?.extract()?,
        block: crate::policy::rank("block"),
    };
    let rows: Vec<_> = spans
        .iter()
        .map(|s| {
            (
                s.start,
                s.end,
                s.kind.clone(),
                s.ruled.clone(),
                s.mail,
                s.parted,
            )
        })
        .collect();
    let parts = outside(
        source.extract()?,
        &rows,
        ranges,
        &policy,
        |value| known.call1((value, ctx))?.extract(),
        |value, precedes| names.split(value, precedes),
        super::invalid,
    )?;
    let mut result = Vec::with_capacity(parts.len());
    for (index, start, end, kind, follows, precedes, split, whole_email) in parts {
        let span = &spans[index];
        let mut changed = if split {
            MergedSpan {
                start,
                end,
                kind,
                sources: span.sources.clone(),
                searchable: true,
                ..MergedSpan::default()
            }
        } else {
            span.clone()
        };
        if !split && whole_email {
            let value = source.get_item(pyo3::types::PySlice::new(
                py,
                start as isize,
                end as isize,
                1,
            ))?;
            changed.value = Some(originals.call1((value,))?.extract()?);
        } else if split || follows || precedes {
            changed.follows = follows;
            changed.precedes = precedes;
        }
        result.push(changed);
    }
    Ok(result)
}

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(outside_spans, m)?)?;
    Ok(())
}
