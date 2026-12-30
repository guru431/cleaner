//! Planning conversations and reviewing edits.
use crate::text::Replacement;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io;

// Only metadata crosses this boundary. Originals are retrieved in the caller
// after a decision has been made about the role and which version to use.
pub struct Item {
    pub seq: usize,
    pub kind: String,
    pub source: String,
    pub status: String,
    pub original: bool,
    pub edited: bool,
    pub aborted: bool,
    pub excluded: bool,
    pub replacements: usize,
}

impl Item {
    fn pending(&self) -> bool {
        matches!(self.status.as_str(), "queued" | "running")
    }

    fn answered(&self) -> bool {
        self.original && matches!(self.status.as_str(), "done" | "partial")
    }

    fn input_role(&self) -> &'static str {
        if self.source == "instruction" {
            "system"
        } else {
            "user"
        }
    }
}

pub fn request_counts(items: &[Item]) -> Vec<usize> {
    let mut counts = Vec::with_capacity(items.len() + 1);
    let mut count = 0;
    for item in items {
        counts.push(count);
        if item.excluded {
            continue;
        }
        if item.kind == "input" && item.status == "done" {
            count += item.replacements;
        } else if item.kind == "answer" && item.source != "local" && item.original && !item.aborted
        {
            count = 0;
        }
    }
    counts.push(count);
    counts
}

// Index in the history, role, use edited text, treat as supplied by the user.
type Candidate = (usize, &'static str, bool, bool);
pub type Selection = (Vec<Candidate>, Vec<(usize, &'static str)>);

pub fn cloud(items: &[Item]) -> Result<Selection, usize> {
    let mut turns = vec![];
    let mut skipped = vec![];
    for (i, item) in items.iter().enumerate() {
        let reason = if item.kind == "input" {
            if item.pending() && !item.excluded {
                return Err(item.seq);
            }
            if item.status == "done" {
                turns.push((i, item.input_role(), false, false));
                continue;
            }
            "текст не очищен"
        } else if item.source == "local" {
            "ответ локальной модели: в нём оригиналы"
        } else if item.aborted {
            "ответ оборван ошибкой провайдера"
        } else if item.answered() {
            let supplied =
                item.edited || matches!(item.source.as_str(), "pasted_answer" | "studio_manual");
            turns.push((i, "assistant", item.edited, supplied));
            continue;
        } else {
            "ответа нет"
        };
        skipped.push((item.seq, reason));
    }
    Ok((turns, skipped))
}

// Index in the history, role, text source. Local messages can contain
// originals and must never be treated as sanitized cloud messages.
pub fn local(
    items: &[Item],
    require_question: bool,
) -> Option<Vec<(usize, &'static str, &'static str)>> {
    let mut plan = vec![];
    let mut last = "";
    for (i, item) in items.iter().enumerate() {
        if item.excluded || item.aborted || !item.original {
            continue;
        }
        let (role, source) = if item.kind == "input" {
            (item.input_role(), "original")
        } else if !last.is_empty() && item.answered() {
            (
                "assistant",
                if item.edited || item.source == "studio_manual" {
                    "edited"
                } else if item.source == "local" {
                    "original"
                } else {
                    "restore"
                },
            )
        } else {
            continue;
        };
        plan.push((i, role, source));
        if role != "system" {
            last = role;
        }
    }
    (!require_question || last == "user").then_some(plan)
}

pub fn skip_answers(roles: &[String]) -> Option<Vec<usize>> {
    let mut skipped = vec![];
    let mut last = "";
    for (i, role) in roles.iter().enumerate() {
        match role.as_str() {
            "system" => {}
            "assistant" if last.is_empty() => skipped.push(i),
            _ => last = role,
        }
    }
    (last == "user").then_some(skipped)
}

pub type Message = (String, String);

pub fn dialogue(rows: Vec<Message>) -> Vec<Message> {
    let mut system = vec![];
    let mut messages: Vec<Message> = vec![];
    for (role, text) in rows {
        if role == "system" {
            system.push(text);
        } else if let Some((_, prev)) = messages.last_mut().filter(|(r, _)| *r == role) {
            prev.push_str("\n\n");
            prev.push_str(&text);
        } else {
            messages.push((role, text));
        }
    }
    if !system.is_empty() {
        messages.insert(0, ("system".into(), system.join("\n\n")));
    }
    messages
}

// OutgoingContext.digest uses Python's default ", " separator even in
// nested arrays. Preserve it for confirmations issued by another runtime.
struct Spaced;
impl serde_json::ser::Formatter for Spaced {
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if !first {
            w.write_all(b", ")?;
        }
        Ok(())
    }
}

pub fn digest(
    provider: &str,
    model: &str,
    system: &str,
    messages: &[Message],
    binding: &str,
) -> String {
    let mut hash = Sha256::new();
    let mut json = serde_json::Serializer::with_formatter(&mut hash, Spaced);
    (provider, model, system, messages, binding)
        .serialize(&mut json)
        .expect("serializing strings into a hash");
    format!("{:x}", hash.finalize())
}

fn common(a: impl Iterator<Item = char>, b: impl Iterator<Item = char>) -> usize {
    a.zip(b).take_while(|(l, r)| l == r).count()
}

pub fn move_splits(
    splits: Vec<(String, String)>,
    old: &str,
    new: &str,
) -> Option<Vec<(String, String)>> {
    let prefix = common(old.chars(), new.chars());
    let suffix = common(old.chars().rev(), new.chars().rev());
    let n = old.chars().count();
    let m = new.chars().count();
    let mut result = Vec::with_capacity(splits.len());
    for (key, owner) in splits {
        let (a, b) = key.split_once(':')?;
        let (a, b) = (a.parse::<usize>().ok()?, b.parse::<usize>().ok()?);
        if a >= b || b > n {
            return None;
        }
        let start = match (b <= prefix, a >= n - suffix) {
            (true, true) if m != n => return None,
            (true, _) => a,
            (false, true) => m - (n - a),
            _ => {
                let name: String = old.chars().skip(a).take(b - a).collect();
                let mut hits = new.match_indices(&name);
                let (i, _) = hits.next()?;
                if hits.next().is_some() || old.matches(&name).nth(1).is_some() {
                    return None;
                }
                new[..i].chars().count()
            }
        };
        result.push((format!("{start}:{}", start + (b - a)), owner));
    }
    Some(result)
}

pub fn example(before: &str, after: &str, context: usize, width: usize) -> Message {
    let prefix = common(before.chars(), after.chars());
    let left = before.chars().count() - prefix;
    let right = after.chars().count() - prefix;
    let suffix = common(
        before.chars().rev().take(left),
        after.chars().rev().take(right),
    );
    let window = |text: &str, len: usize| {
        let mut out = String::new();
        if prefix > context {
            out.push('…');
        }
        let mut chars = text.chars().skip(prefix.saturating_sub(context));
        out.extend(chars.by_ref().take(prefix.min(context)));
        let changed = len - suffix;
        if changed > width {
            let take = width.saturating_sub(1);
            out.extend(chars.by_ref().take(take));
            chars.nth(changed - take - 1);
            out.push('…');
        } else {
            out.extend(chars.by_ref().take(changed));
        }
        out.extend(chars.take(context));
        if suffix > context {
            out.push('…');
        }
        out
    };
    (window(before, left), window(after, right))
}

type Spans = BTreeMap<(usize, usize), String>;

fn exposed(source: &Spans, target: &Spans) -> usize {
    let mut intervals: Vec<(usize, usize)> = vec![];
    for &(a, b) in target.keys() {
        if let Some((_, end)) = intervals.last_mut().filter(|(_, end)| *end >= a) {
            *end = (*end).max(b);
        } else {
            intervals.push((a, b));
        }
    }
    let mut i = 0;
    source
        .keys()
        .filter(|&&(a, b)| {
            while i < intervals.len() && intervals[i].1 <= a {
                i += 1;
            }
            i == intervals.len() || intervals[i].0 > a || intervals[i].1 < b
        })
        .count()
}

pub fn changes(
    old: Vec<Replacement>,
    new: Vec<Replacement>,
    was: HashSet<String>,
    now: HashSet<String>,
) -> (usize, usize, usize, usize) {
    let collect = |spans: Vec<Replacement>| {
        spans
            .into_iter()
            .map(|(a, b, s)| ((a, b), s))
            .collect::<Spans>()
    };
    let (a, b) = (collect(old), collect(new));
    let relabeled = b
        .iter()
        .filter(|(pos, text)| a.get(pos).is_some_and(|s| s != *text))
        .count();
    (
        exposed(&b, &a),
        exposed(&a, &b),
        relabeled,
        now.difference(&was).count(),
    )
}

#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::{Item, Message, Replacement, Selection, changes, cloud, digest, example, local};
    use pyo3::prelude::*;
    type Row = (usize, String, String, String, bool, bool, bool, bool, usize);

    fn items(rows: Vec<Row>) -> Vec<Item> {
        rows.into_iter()
            .map(
                |(seq, kind, source, status, original, edited, aborted, excluded, replacements)| {
                    Item {
                        seq,
                        kind,
                        source,
                        status,
                        original,
                        edited,
                        aborted,
                        excluded,
                        replacements,
                    }
                },
            )
            .collect()
    }
    #[pyfunction]
    fn request_counts(rows: Vec<Row>) -> Vec<usize> {
        super::request_counts(&items(rows))
    }
    #[pyfunction]
    fn cloud_turns(rows: Vec<Row>) -> PyResult<Selection> {
        cloud(&items(rows)).map_err(pyo3::exceptions::PyValueError::new_err)
    }
    #[pyfunction]
    fn local_turns(
        rows: Vec<Row>,
        require_question: bool,
    ) -> Option<Vec<(usize, &'static str, &'static str)>> {
        local(&items(rows), require_question)
    }
    #[pyfunction]
    fn skip_answers(roles: Vec<String>) -> Option<Vec<usize>> {
        super::skip_answers(&roles)
    }
    #[pyfunction]
    fn dialogue(py: Python<'_>, rows: Vec<Message>) -> Vec<Message> {
        py.detach(|| super::dialogue(rows))
    }
    #[pyfunction]
    fn outgoing_digest(
        py: Python<'_>,
        provider: &str,
        model: &str,
        system: &str,
        messages: Vec<Message>,
        binding: &str,
    ) -> String {
        py.detach(|| digest(provider, model, system, &messages, binding))
    }
    #[pyfunction]
    fn move_splits(
        py: Python<'_>,
        splits: Vec<(String, String)>,
        old: &str,
        new: &str,
    ) -> Option<Vec<(String, String)>> {
        py.detach(|| super::move_splits(splits, old, new))
    }
    #[pyfunction]
    fn edit_example(
        py: Python<'_>,
        before: &str,
        after: &str,
        context: usize,
        width: usize,
    ) -> Message {
        py.detach(|| example(before, after, context, width))
    }
    #[pyfunction]
    fn edit_changes(
        py: Python<'_>,
        old: Vec<Replacement>,
        new: Vec<Replacement>,
        was: Vec<String>,
        now: Vec<String>,
    ) -> (usize, usize, usize, usize) {
        py.detach(|| {
            changes(
                old,
                new,
                was.into_iter().collect(),
                now.into_iter().collect(),
            )
        })
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(request_counts, m)?)?;
        m.add_function(wrap_pyfunction!(cloud_turns, m)?)?;
        m.add_function(wrap_pyfunction!(local_turns, m)?)?;
        m.add_function(wrap_pyfunction!(skip_answers, m)?)?;
        m.add_function(wrap_pyfunction!(dialogue, m)?)?;
        m.add_function(wrap_pyfunction!(outgoing_digest, m)?)?;
        m.add_function(wrap_pyfunction!(move_splits, m)?)?;
        m.add_function(wrap_pyfunction!(edit_example, m)?)?;
        m.add_function(wrap_pyfunction!(edit_changes, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_relocation_requires_one_position() {
        let split = || vec![("0:3".to_string(), "id".to_string())];
        assert_eq!(
            move_splits(split(), "Аня 🌼", "🌼 Аня 🌼").unwrap()[0].0,
            "2:5"
        );
        assert!(move_splits(split(), "Аня", "Аня Аня").is_none());
    }
    #[test]
    fn preview_windows_are_character_based() {
        assert_eq!(
            example("🚉АБВГДЕ🚉", "🚉АxyДЕ🚉", 1, 2),
            ("…АБ…Д…".into(), "…АxyД…".into())
        );
        let span = |a, b| (a, b, "a".to_owned());
        assert_eq!(
            changes(
                vec![span(0, 4)],
                vec![span(0, 1), span(1, 4)],
                HashSet::new(),
                HashSet::new()
            ),
            (0, 0, 0, 0)
        );
    }
}
