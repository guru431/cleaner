//! Collect infrastructure candidates using the same offline PSL and
//! custom suffix snapshot as the chat resolver.
use super::{Detected, DomainRules, Host, Input, Words, accounts, addresses, dotted, word};
use crate::detectors::capture::{Obj, first, group, matches, span};
use crate::detectors::invalid;
use pyo3::prelude::*;

#[derive(FromPyObject)]
pub(super) struct Patterns<'py> {
    ipv6: Obj<'py>,
    named: Vec<(String, Obj<'py>)>,
    plain: Obj<'py>,
    escaped: Vec<Obj<'py>>,
    labelled: Obj<'py>,
    login: Obj<'py>,
    profile: Obj<'py>,
    dn: Obj<'py>,
}

fn networks<'py>(source: &Obj<'py>, p: &Patterns<'py>) -> PyResult<Vec<Detected>> {
    let text = source.extract::<&str>()?;
    let mut v6 = vec![];
    if re!(r":[A-Fa-f0-9]{0,4}:").is_match(text) {
        for hit in matches(&p.ipv6, source)? {
            v6.push(group(&hit?, "addr")?);
        }
    }
    source
        .py()
        .detach(|| {
            let v4 = crate::detectors::network::ipv4(text);
            let macs = crate::detectors::network::macs(text);
            if v4.is_empty() && v6.is_empty() && macs.is_empty() {
                return Some(vec![]);
            }
            addresses(text, &v4, &v6, &macs)
        })
        .ok_or_else(invalid)
}

fn host_rows<'py>(source: &Obj<'py>, p: &Patterns<'py>) -> PyResult<Vec<Host>> {
    let mut rows = vec![];
    let text = source.extract::<&str>()?;
    // Each pattern in this group needs a literal path, flag or log
    // separator. Skip the Python regex engine if that literal is absent.
    for (required, pattern) in &p.named {
        if !text.contains(required.as_str()) {
            continue;
        }
        let list = pattern.getattr("groupindex")?.contains("hosts")?;
        for m in matches(pattern, source)? {
            let m = m?;
            if list {
                let base = group(&m, "hosts")?.0;
                let values = m.get_item("hosts")?;
                let input = Input::new(values.extract()?);
                for part in re!(r"[\p{L}\p{N}_.-]+").find_iter(input.text) {
                    rows.push((
                        base + input.position(part.start()),
                        base + input.position(part.end()),
                        "named".to_owned(),
                    ));
                }
            } else {
                let (a, b) = group(&m, "host")?;
                rows.push((a, b, "named".to_owned()));
            }
        }
    }
    rows.extend(crate::detectors::hosts::host_candidates(text));
    let mut collect = |pattern: &Obj<'py>, kind: &str| -> PyResult<()> {
        for m in matches(pattern, source)? {
            let (a, b) = span(&m?)?;
            rows.push((a, b, kind.to_owned()));
        }
        Ok(())
    };
    if text.contains('.') {
        collect(&p.plain, "plain")?;
    }
    if text.contains(r"\.") {
        for pattern in &p.escaped {
            collect(pattern, "escaped")?;
        }
    }
    if text.contains('<') || text.contains("[[") {
        collect(&p.labelled, "labelled")?;
    }
    Ok(rows)
}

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
    p: Patterns<'py>,
    rules: &DomainRules,
    psl: (Obj<'py>, Obj<'py>, Obj<'py>, usize),
    placeholders: Words,
) -> PyResult<Vec<Detected>> {
    let (private, suffix, split_name, longest) = psl;
    let text = source.extract::<&str>()?;
    let mut out = networks(source, &p)?;
    let rows = host_rows(source, &p)?;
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
    let mut logins = vec![];
    if text.contains('\\') || text.contains("%5") {
        for hit in matches(&p.login, source)? {
            let hit = hit?;
            logins.push((
                group(&hit, "dom")?,
                first(&hit, &["login", "jlogin", "ulogin"])?,
            ));
        }
    }
    let mut profiles = vec![];
    if text.contains(['/', '\\']) {
        for hit in matches(&p.profile, source)? {
            profiles.push(first(&hit?, &["spaced", "login"])?);
        }
    }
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
                .detach(|| accounts(text, &logins, &profiles, known, &builtin, &placeholders))
                .ok_or_else(invalid)?,
        );
    }
    for ((a, b), domain) in crate::detectors::hosts::personal_sites(text) {
        if suffix.call1((domain,))?.is_truthy()? {
            out.push((a, b, "ACCOUNT", false));
        }
    }
    if text.contains("S-1-5-21-") {
        let input = Input::new(text);
        let part = |c| word(c) || c == '-';
        for hit in re!(r"S-1-5-21-\d+-\d+-\d+(?:-\d+)?").find_iter(text) {
            if !text[..hit.start()].ends_with(part) && !text[hit.end()..].starts_with(part) {
                out.push((
                    input.position(hit.start()),
                    input.position(hit.end()),
                    "SID",
                    true,
                ));
            }
        }
    }
    if text.contains('=') && text.contains(',') {
        for hit in matches(&p.dn, source)? {
            let (a, b) = span(&hit?)?;
            out.push((a, b, "DN", false));
        }
    }
    Ok(out)
}
