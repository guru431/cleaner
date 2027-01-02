//! The same canonical spellings govern nested holds and the final check.
use crate::{
    entities,
    leak::{Index, Owner},
    matching::{Bounds, digit_keys},
    merge,
};
use std::collections::{HashMap, HashSet};

type Range = (usize, usize);
pub type Source = (Owner, String, Vec<String>);
pub type Detection = (String, usize, usize, bool);
pub(crate) const STRICT_TYPES: [&str; 5] = ["IP", "MAC", "HOST", "DOMAIN", "SID"];

pub fn rank(policy: &str) -> u8 {
    match policy {
        "block" => 2,
        "hide" => 1,
        _ => 0,
    }
}

fn in_addresses(addresses: &HashSet<String>, key: &str) -> bool {
    addresses.contains(key)
        || key
            .split_once('/')
            .is_some_and(|(bare, _)| addresses.contains(bare))
}

// Sources are in precedence order: chat entities, then dictionary entries.
pub fn index(
    open: HashSet<String>,
    rows: Vec<Source>,
    disabled: &HashSet<String>,
) -> Result<Index, aho_corasick::BuildError> {
    let addresses = entities::addresses(open.iter().map(String::as_str), false);
    let mut forms = vec![];
    let mut ips = HashMap::new();
    let mut numbers = HashMap::new();
    for (owner, kind, values) in rows {
        if disabled.contains(&kind) {
            continue;
        }
        let strict = STRICT_TYPES.contains(&kind.as_str());
        for value in values {
            if !open.is_empty() && open.contains(&value.to_lowercase()) {
                continue;
            }
            if kind == "IP"
                && let Some(key) = entities::ip_text(&value, false, false)
            {
                if in_addresses(&addresses, &key) {
                    continue;
                }
                ips.entry(key).or_insert_with(|| owner.clone());
            }
            for key in digit_keys(&kind, &value) {
                numbers.entry(key).or_insert_with(|| owner.clone());
            }
            forms.push((
                value,
                if strict {
                    Bounds::Strict
                } else {
                    Bounds::Letters
                },
                owner.clone(),
            ));
        }
    }
    Index::new(open.into_iter().collect(), forms, ips, numbers)
}

pub fn held(
    text: &str,
    resolved: &[Range],
    found: Vec<Detection>,
    open: &HashSet<String>,
) -> Option<Vec<Vec<String>>> {
    let mut intervals = vec![];
    let mut addresses = None;
    let longest = open
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or_default();
    let chars: Vec<_> = if open.is_empty() {
        vec![]
    } else {
        text.chars().collect()
    };
    for (kind, start, end, manual) in found {
        if manual || end <= start {
            continue;
        }
        if !open.is_empty() {
            let value = || chars.get(start..end).map(|s| s.iter().collect::<String>());
            let opened = match kind.as_str() {
                "IP" => {
                    let keys = addresses.get_or_insert_with(|| {
                        entities::addresses(open.iter().map(String::as_str), false)
                    });
                    entities::ip_text(&value()?.to_lowercase(), false, false)
                        .is_some_and(|key| in_addresses(keys, &key))
                }
                "HOST" | "DOMAIN" => open.contains(&entities::dotted(&value()?).to_lowercase()),
                _ => end - start <= longest && open.contains(&value()?.to_lowercase()),
            };
            if opened {
                continue;
            }
        }
        intervals.push((kind, start, end));
    }
    Some(merge::held(resolved, intervals))
}

pub fn covered(values: &[Range], resolved: &[Range]) -> bool {
    let mut i = 0;
    for &(a, b) in values {
        while i < resolved.len() && resolved[i].1 <= a {
            i += 1;
        }
        if i == resolved.len() || resolved[i].0 > a || resolved[i].1 < b {
            return false;
        }
    }
    true
}

pub type Pasted = (Vec<String>, Option<Vec<String>>);
pub fn pasted(
    rows: Vec<Pasted>,
    owners: HashMap<String, (String, Vec<String>)>,
    open: &HashSet<String>,
    blocked: &[String],
) -> Vec<Vec<String>> {
    let active: HashMap<_, _> = owners
        .into_iter()
        .filter_map(|(id, (kind, forms))| {
            (forms.is_empty() || !forms.iter().all(|s| open.contains(&s.to_lowercase())))
                .then_some((id, kind))
        })
        .collect();
    rows.into_iter()
        .map(|(ids, nested)| {
            let mut types = vec![];
            for kind in ids.iter().filter_map(|id| active.get(id)) {
                if !types.contains(kind) {
                    types.push(kind.clone());
                }
            }
            // The owner comes before any compound hostname components. Only an
            // active owner carries the nested types from the original occurrence.
            if ids.first().is_some_and(|id| active.contains_key(id)) {
                for kind in nested.as_deref().unwrap_or(blocked) {
                    if !types.contains(kind) {
                        types.push(kind.clone());
                    }
                }
            }
            types
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_and_opened_forms_do_not_block_but_nested_secrets_do() {
        let open = HashSet::from(["10.2.3.4".into()]);
        let found = vec![
            ("IP".into(), 0, 15, false),
            ("SECRET".into(), 1, 4, false),
            ("HOST".into(), 0, 3, true),
        ];
        assert_eq!(
            held("010.002.003.004", &[(0, 15)], found, &open).unwrap(),
            [["SECRET"]]
        );
        let active = HashMap::from([("e".to_string(), ("HOST".into(), vec![]))]);
        let fallback = vec!["SECRET".to_owned()];
        assert_eq!(
            pasted(vec![(vec!["e".into()], None)], active, &open, &fallback),
            [["HOST", "SECRET"]]
        );
    }
}
