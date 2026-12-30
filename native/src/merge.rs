//! FR-3.3: union of overlapping findings. Type precedence and policy
//! strictness are separate decisions. Never weaken a whole-value policy.
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

pub struct Finding {
    pub start: usize,
    pub end: usize,
    pub kind: String,
    pub source: String,
    pub validated: bool,
    pub searchable: bool,
    pub strictness: u8,
}

impl Finding {
    fn rank(&self) -> u8 {
        if self.source == "manual" {
            0
        } else if self.kind == "SECRET" {
            1
        } else if self.validated {
            2
        } else if self.source == "ner" {
            4
        } else if self.source == "llm" {
            5
        } else {
            3
        }
    }

    fn width(&self) -> usize {
        self.end - self.start
    }

    fn record(&self) -> bool {
        matches!(self.kind.as_str(), "HOST" | "DOMAIN" | "EMAIL")
    }
}

pub struct Merged {
    pub start: usize,
    pub end: usize,
    pub selected: usize,
    pub sources: Vec<usize>,
    pub searchable: bool,
    pub forms: Vec<usize>,
    pub ruled: Vec<usize>,
    pub mail: bool,
    pub parted: bool,
    pub validated: bool,
}

// Return indices into the input so the caller can keep its own IDs, spellings
// and enum values. Only the host needs the effective public suffix list.
pub fn merge<E>(
    rows: &[Finding],
    mut opened: impl FnMut(usize, usize, usize, bool) -> Result<bool, E>,
    mut keep: impl FnMut(&[usize], usize, usize) -> Result<Option<String>, E>,
) -> Result<Vec<Merged>, E> {
    let mut order: Vec<_> = (0..rows.len())
        .filter(|&i| rows[i].end > rows[i].start)
        .collect();
    order.sort_by_key(|&i| (rows[i].start, Reverse(rows[i].end)));
    let mut out = Vec::new();
    let mut cursor = 0;
    while cursor < order.len() {
        let first = cursor;
        let start = rows[order[first]].start;
        let mut end = rows[order[first]].end;
        cursor += 1;
        while cursor < order.len() && rows[order[cursor]].start < end {
            end = end.max(rows[order[cursor]].end);
            cursor += 1;
        }
        let group = &order[first..cursor];
        let whole = |i: usize| rows[i].start == start && rows[i].end == end;
        let senior = group
            .iter()
            .copied()
            .min_by_key(|&i| {
                let s = &rows[i];
                (
                    s.rank(),
                    Reverse(if s.source == "manual" {
                        s.strictness
                    } else {
                        0
                    }),
                    Reverse(s.width()),
                )
            })
            .unwrap();
        let manual = rows[senior].source == "manual";
        if !manual && opened(start, end, senior, true)? {
            continue;
        }
        let mut selected = senior;
        let mut kept = false;
        if manual
            && group
                .iter()
                .any(|&i| whole(i) && rows[i].source != "manual" && rows[i].record())
            && let Some(kind) = keep(group, start, end)?
            && let Some(&i) = group.iter().find(|&&i| rows[i].kind == kind)
        {
            selected = i;
            kept = true;
        }
        if let Some(strict) = group
            .iter()
            .copied()
            .filter(|&i| whole(i) && rows[i].source != "manual")
            .min_by_key(|&i| (Reverse(rows[i].strictness), rows[i].rank()))
            && rows[strict].strictness > rows[selected].strictness
        {
            selected = strict;
        }
        let mut ruled = Vec::new();
        let mut mail = false;
        if manual && !kept {
            let mut reach = 0;
            let mut record = false;
            for &i in group {
                let s = &rows[i];
                if s.source == "manual" || !s.record() {
                    continue;
                }
                if s.kind == "EMAIL" {
                    mail = true;
                    reach = reach.max(s.end);
                } else if s.end <= reach {
                    continue;
                }
                record = true;
                if s.strictness > rows[selected].strictness {
                    selected = i;
                }
            }
            if record {
                ruled.extend(
                    group
                        .iter()
                        .copied()
                        .filter(|&i| rows[i].source == "manual"),
                );
            }
        }
        let mut parted = false;
        if mail || rows[selected].kind == "EMAIL" {
            for &i in group {
                let s = &rows[i];
                if s.source != "manual"
                    && !whole(i)
                    && s.strictness > rows[selected].strictness
                    && !opened(s.start, s.end, i, false)?
                {
                    ruled.push(i);
                    mail = true;
                    parted = true;
                }
            }
        }
        let mut seen = HashSet::new();
        let sources = group
            .iter()
            .copied()
            .filter(|&i| seen.insert(rows[i].source.as_str()))
            .collect();
        let forms_of_type = group
            .iter()
            .copied()
            .filter(|&i| rows[i].kind == rows[selected].kind && rows[i].searchable);
        let covered = group.iter().copied().any(whole);
        let searchable = covered && forms_of_type.clone().next().is_some();
        let forms = if covered {
            vec![]
        } else {
            forms_of_type.collect()
        };
        let validated =
            rows[senior].validated && rows[senior].kind == rows[selected].kind && whole(senior);
        out.push(Merged {
            start,
            end,
            selected,
            sources,
            searchable,
            forms,
            ruled,
            mail,
            parted,
            validated,
        });
    }
    Ok(out)
}

// For each resolved span, track every type hidden inside it once, in first
// appearance order. Re-evaluating the policy later must still see these types.
pub fn held(resolved: &[(usize, usize)], found: Vec<(String, usize, usize)>) -> Vec<Vec<String>> {
    let mut types = Vec::new();
    let mut intervals: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (kind, start, end) in found {
        intervals
            .entry(kind.clone())
            .or_insert_with(|| {
                types.push(kind);
                Vec::new()
            })
            .push((start, end));
    }
    let mut result = vec![Vec::new(); resolved.len()];
    for kind in types {
        let pieces = intervals.get_mut(&kind).unwrap();
        pieces.sort_unstable();
        let mut i = 0;
        for &(start, end) in pieces.iter() {
            while i < resolved.len() && resolved[i].1 <= start {
                i += 1;
            }
            while i < resolved.len() && resolved[i].0 < end {
                result[i].push(kind.clone());
                i += 1;
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manual_retyping_cannot_bypass_block() {
        let rows = [
            ("TERM", "manual", 0),
            ("PHONE", "rules", 2),
            ("SECRET", "secrets", 1),
        ]
        .map(|(kind, src, strictness)| Finding {
            start: 1,
            end: 10,
            kind: kind.into(),
            source: src.into(),
            validated: false,
            searchable: true,
            strictness,
        });
        let merged = merge(&rows, |_, _, _, _| Ok::<_, ()>(false), |_, _, _| Ok(None)).unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(rows[merged[0].selected].kind, "PHONE");
    }
}
