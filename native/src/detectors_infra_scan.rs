//! Collect infrastructure candidates using the same offline PSL and
//! custom suffix snapshot as the chat resolver.
use super::{DomainRules, Input, Words, accounts, candidates, dotted};
use crate::detectors::capture::Obj;
use crate::detectors::invalid;
use crate::detectors::{Span, vocabulary::PROFILE_NAMES};
use pyo3::prelude::*;

fn known_domains(ctx: &Obj<'_>) -> PyResult<Words> {
    let mut known = Words::new();
    for row in ctx.getattr("known")?.try_iter()? {
        let row = row?;
        if row.get_item(1)?.eq("DOMAIN")? {
            known.insert(row.get_item(0)?.extract::<&str>()?.to_lowercase());
        }
    }
    for entry in ctx.getattr("settings")?.getattr("always")?.try_iter()? {
        let entry = entry?;
        if entry.getattr("type")?.eq("DOMAIN")? {
            known.insert(entry.getattr("value")?.extract::<&str>()?.to_lowercase());
            for form in entry.getattr("aliases")?.try_iter()? {
                known.insert(form?.extract::<&str>()?.to_lowercase());
            }
        }
    }
    Ok(known)
}

#[pyfunction]
pub(super) fn detect_infra<'py>(
    source: &Obj<'py>,
    ctx: &Obj<'py>,
    rules: &DomainRules,
    psl: (Obj<'py>, Obj<'py>, Obj<'py>, usize),
) -> PyResult<Vec<Span>> {
    let (private, suffix, split_name, longest) = psl;
    let text = source.extract::<&str>()?;
    let found = source
        .py()
        .detach(|| candidates(text))
        .ok_or_else(invalid)?;
    let mut out = found.networks;
    let rows = found.hosts;
    if !rows.is_empty() {
        let issued = (
            ctx.getattr("issued_domains")?.extract()?,
            ctx.getattr("issued_names")?.extract()?,
        );
        let never = ctx.getattr("settings")?.getattr("never")?;
        let hits = rules.detect_hosts(text, rows, issued, (never, longest), &private, &suffix)?;
        let input = Input::new(text);
        for (start, end, force) in hits {
            let domain = if force {
                false
            } else {
                let parts =
                    split_name.call1((dotted(input.slice((start, end)).ok_or_else(invalid)?),))?;
                parts.get_item(1)?.is_truthy()? && !parts.get_item(0)?.is_truthy()?
            };
            out.push((start, end, if domain { "DOMAIN" } else { "HOST" }, false));
        }
    }
    let logins = found.logins;
    let profiles = found.profiles;
    if !logins.is_empty() || !profiles.is_empty() {
        let known = if logins.is_empty() {
            Words::new()
        } else {
            known_domains(ctx)?
        };
        let builtin = ctx
            .getattr("builtin")?
            .getattr("builtin_accounts")?
            .extract()?;
        out.extend(
            source
                .py()
                .detach(|| accounts(text, &logins, &profiles, known, &builtin, &PROFILE_NAMES))
                .ok_or_else(invalid)?,
        );
    }
    for ((a, b), domain) in found.sites {
        if suffix.call1((domain,))?.is_truthy()? {
            out.push((a, b, "ACCOUNT", false));
        }
    }
    out.extend(found.identifiers);
    Span::from_rows(
        source.py(),
        "infra",
        out.into_iter()
            .map(|(a, b, t, validated)| (a, b, t, validated, true)),
    )
}
