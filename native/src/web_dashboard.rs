//! Administrative counters are computed solely from snapshots already
//! selected for the administrator. No request text enters the quality report.
use super::{Dict, Obj};
use crate::text::space;
use pyo3::prelude::*;
use std::collections::{BTreeSet, HashMap};

#[pyfunction]
fn internal_suffix(value: &str) -> Option<String> {
    let value = value.trim_matches(space).to_lowercase();
    let value = value.trim_start_matches(['*', '.']);
    value
        .split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .then(|| value.to_owned())
}

fn enabled(rows: &Obj<'_>) -> PyResult<usize> {
    let mut count = 0;
    for row in rows.try_iter()? {
        count += usize::from(row?.getattr("enabled")?.is_truthy()?);
    }
    Ok(count)
}

type Counters = (usize, usize, usize, usize, usize, usize, usize);

#[pyfunction]
fn settings_totals(
    providers: &Obj<'_>,
    policies: &Dict<'_>,
    defaults: &Dict<'_>,
    dictionary: &Obj<'_>,
    patterns: &Obj<'_>,
    users: &Obj<'_>,
) -> PyResult<Counters> {
    let (mut off, mut changed, mut always, mut disabled, mut admins) = (0, 0, 0, 0, 0);
    for (kind, policy) in policies.iter() {
        off += usize::from(policy.eq("off")?);
        changed += usize::from(!policy.is(&defaults.as_any().get_item(kind)?));
    }
    for row in dictionary.try_iter()? {
        always += usize::from(row?.getattr("list")?.eq("always")?);
    }
    for user in users.try_iter()? {
        let user = user?;
        if user.getattr("disabled")?.is_truthy()? {
            disabled += 1;
        } else if user.getattr("role")?.eq("admin")? {
            admins += 1;
        }
    }
    Ok((
        enabled(providers)?,
        off,
        changed,
        always,
        enabled(patterns)?,
        disabled,
        admins,
    ))
}

#[derive(Default, FromPyObject)]
#[pyo3(from_item_all)]
struct Detected {
    entities: [i64; 2],
    mentions: [i64; 2],
    found: i64,
    correct: i64,
    typed: i64,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Layer {
    types: HashMap<String, Detected>,
    chars: [i64; 3],
    overmasked: [i64; 2],
}

fn share([part, total]: [i64; 2]) -> String {
    if total == 0 {
        "—".to_owned()
    } else {
        format!("{:.3} ({part}/{total})", part as f64 / total as f64)
    }
}

type Quality = (Vec<Vec<String>>, Vec<(String, Vec<String>)>);

#[pyfunction]
fn quality_tables(layers: Vec<Layer>, template: &str) -> Quality {
    let mut metrics = vec![Vec::new(); 6];
    let mut names = BTreeSet::new();
    for layer in &layers {
        let (mut correct, mut found, mut typed) = (0, 0, 0);
        for (name, row) in &layer.types {
            names.insert(name);
            correct += row.correct;
            found += row.found;
            typed += row.typed;
        }
        let [outside, masked, remaining] = layer.chars;
        metrics[0].push(share([correct, found]));
        metrics[1].push(share([typed, correct]));
        metrics[2].push(share([outside, masked]));
        metrics[3].push(share([outside, remaining]));
        metrics[4].push(share(layer.overmasked));
        metrics[5].push((found - correct).to_string());
    }
    let empty = Detected::default();
    let by_type = names
        .into_iter()
        .map(|name| {
            let cells = layers
                .iter()
                .map(|layer| {
                    let row = layer.types.get(name).unwrap_or(&empty);
                    template
                        .replace("{entities}", &share(row.entities))
                        .replace("{mentions}", &share(row.mentions))
                        .replace("{precision}", &share([row.correct, row.found]))
                })
                .collect();
            (name.clone(), cells)
        })
        .collect();
    (metrics, by_type)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(settings_totals, m)?)?;
    m.add_function(wrap_pyfunction!(internal_suffix, m)?)?;
    m.add_function(wrap_pyfunction!(quality_tables, m)?)?;
    Ok(())
}
