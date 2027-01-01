//! DNS names in prose, regex literals and partially replaced text.
use super::{Host, Input, word};
use crate::text::decimal;

fn name_start(before: &str) -> bool {
    !before.ends_with(|c| word(c) || matches!(c, '$' | '-'))
        && !before
            .strip_suffix('.')
            .is_some_and(|s| s.ends_with(|c| word(c) || r"\/-".contains(c)))
        && !before
            .strip_suffix('@')
            .is_some_and(|s| s.ends_with(|c| word(c) || ".+-".contains(c)))
}

fn escaped_start(before: &str) -> bool {
    !before.ends_with(|c| word(c) || matches!(c, '$' | '-' | '\\'))
        && ![".", r"\.", r"\\."].iter().any(|&dot| {
            before
                .strip_suffix(dot)
                .is_some_and(|s| s.ends_with(|c| word(c) || c == '-'))
        })
}

fn dot(tail: &str, escaped: bool) -> Option<usize> {
    if tail.starts_with('.') {
        Some(1)
    } else if escaped && tail.starts_with(r"\.") {
        Some(2)
    } else if escaped && tail.starts_with(r"\\.") {
        Some(3)
    } else {
        None
    }
}

fn chain(text: &str, mut start: usize, escaped: bool) -> Option<usize> {
    let mut dotted = false;
    loop {
        let part = &text[start..];
        let mut len = 0;
        let mut end = start;
        for ch in part.chars().take_while(|&ch| word(ch) || ch == '-') {
            len += 1;
            if len > 63 {
                return None;
            }
            end += ch.len_utf8();
        }
        let next = dot(&text[end..], escaped)
            .map(|sep| end + sep)
            .filter(|&i| text[i..].starts_with(word));
        if let Some(after) = next {
            if text[..end].ends_with('-') {
                return None;
            }
            dotted = true;
            start = after;
        } else {
            return (dotted && len >= 2 && !part.starts_with(|c| decimal(c) || c == '_'))
                .then_some(end);
        }
    }
}

fn labelled(input: &Input<'_>, out: &mut Vec<Host>) {
    let text = input.text;
    let part = re!(r"^(?:[\p{L}\p{N}_-]+|<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\])");
    let mut from = 0;
    for (i, c) in text.char_indices() {
        if i < from || !(word(c) || matches!(c, '-' | '<' | '[')) || !name_start(&text[..i]) {
            continue;
        }
        let mut start = i;
        let mut has_label = false;
        let mut end = i;
        while let Some(m) = part.find(&text[start..]) {
            has_label |= m.as_str().starts_with(['<', '[']);
            end = start + m.end();
            let Some(sep) = dot(&text[end..], true) else {
                break;
            };
            start = end + sep;
        }
        if has_label {
            from = end;
            if text[i..end].contains('.') {
                out.push((input.position(i), input.position(end), "labelled".into()));
            }
        }
    }
}

pub(super) fn collect(input: &Input<'_>, out: &mut Vec<Host>) {
    let text = input.text;
    if !text.contains('.') {
        return;
    }
    let escaped = text.contains(r"\.");
    let mut regex = vec![];
    let mut bounded = vec![];
    for (i, c) in text.char_indices() {
        if !word(c) {
            continue;
        }
        let before = &text[..i];
        let push =
            |end: usize, kind: &str| (input.position(i), input.position(end), kind.to_owned());
        if name_start(before)
            && let Some(end) = chain(text, i, false)
        {
            out.push(push(end, "plain"));
        }
        if !escaped {
            continue;
        }
        // A paired \b ... \b is a regex word boundary, C:\Users\bob is not.
        let wrapped = before.ends_with(r"\b") && !before.ends_with(r"\\\b");
        if (wrapped || escaped_start(before))
            && let Some(end) = chain(text, i, true)
            && text[i..end].contains(r"\.")
        {
            if !wrapped {
                regex.push(push(end, "escaped"));
            } else if [r"\b", r"\\b"].iter().any(|&end_mark| {
                text[end..]
                    .strip_prefix(end_mark)
                    .is_some_and(|s| !s.starts_with(word))
            }) {
                bounded.push(push(end, "escaped"));
            }
        }
    }
    out.extend(regex);
    out.extend(bounded);
    if text.contains('<') || text.contains("[[") {
        labelled(input, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotfiles_escaped_names_and_pasted_labels() {
        let input =
            Input::new(r"⚙ *.corp.test ~/.env.local \bвеб\.example\.ru\b host.<ORG_1>.example");
        let mut out = vec![];
        collect(&input, &mut out);
        let hits: Vec<_> = out
            .into_iter()
            .map(|(a, b, _)| input.slice((a, b)).unwrap())
            .collect();
        assert_eq!(
            hits,
            [r"corp.test", r"веб\.example\.ru", r"host.<ORG_1>.example"]
        );
    }
}
