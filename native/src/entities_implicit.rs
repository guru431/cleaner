//! Bare links can appear only after substitution. Check email addresses first:
//! reinstating a raw label can expose a new scheme-less link after its closing bracket.
use super::{
    digit,
    links::BareLinks,
    post::{Counts, Output, protect_links},
    readers::LinkReaders,
};
use crate::{
    restore::Piece,
    text::{Offsets, space},
};
use regex::Regex;
use std::sync::LazyLock;

type Range = (usize, usize);

pub enum Check<'a> {
    Suffix(&'a str),
    Original(&'a str),
    Own(&'a str),
}

fn restored(piece: &Piece) -> bool {
    matches!(piece.1.as_deref(), Some("restored" | "altered" | "derived"))
}

/// All positions count characters. The next restored piece is precomputed so
/// overlapping candidate paths are checked without repeatedly scanning their tails.
struct Layout<'a> {
    pieces: &'a [Piece],
    text: String,
    chars: Vec<char>,
    starts: Vec<usize>,
    next: Vec<usize>,
}

impl<'a> Layout<'a> {
    fn new(pieces: &'a [Piece]) -> Self {
        let mut starts = Vec::with_capacity(pieces.len() + 1);
        let mut text = String::new();
        let mut pos = 0;
        for (value, _, _) in pieces {
            starts.push(pos);
            text.push_str(value);
            pos += value.chars().count();
        }
        starts.push(pos);
        let chars = text.chars().collect();
        let mut next = vec![pieces.len(); pieces.len() + 1];
        for i in (0..pieces.len()).rev() {
            next[i] = if restored(&pieces[i]) { i } else { next[i + 1] };
        }
        Self {
            pieces,
            text,
            chars,
            starts,
            next,
        }
    }

    fn at(&self, pos: usize) -> usize {
        self.starts.partition_point(|&v| v <= pos) - 1
    }

    fn cuttable(&self, start: usize, end: usize) -> bool {
        start < end && self.next[self.at(start) + 1] <= self.at(end - 1)
    }

    fn reverted(&self, pos: usize, spans: &[Range]) -> bool {
        let i = self.at(pos);
        if !restored(&self.pieces[i]) {
            return false;
        }
        let count = spans.partition_point(|&(start, _)| start < self.starts[i + 1]);
        count > 0 && spans[count - 1].1 > self.starts[i]
    }

    // Only originals that are fully contained in the host can be replaced
    // by their raw spelling. A cut through a mark leaves the host untrusted.
    fn written(&self, start: usize, end: usize) -> Option<String> {
        let mut out = String::new();
        for i in self.at(start)..=self.at(end.checked_sub(1)?) {
            let (value, _, raw) = &self.pieces[i];
            if value == raw {
                out.extend(&self.chars[start.max(self.starts[i])..end.min(self.starts[i + 1])]);
            } else if start <= self.starts[i] && self.starts[i + 1] <= end {
                out.push_str(raw);
            } else {
                return None;
            }
        }
        Some(out)
    }

    fn foreign_email<E>(
        &self,
        bounds: (usize, usize, usize, usize),
        domain: &str,
        readers: &LinkReaders,
        check: &mut impl FnMut(Check<'_>) -> Result<bool, E>,
    ) -> Result<bool, E> {
        let (start, at, domain_start, end) = bounds;
        if at <= start || end <= domain_start {
            return Ok(false);
        }
        let last = self.at(end - 1);
        if self.at(start) == last
            || self.next[self.at(start)] > self.at(at - 1)
            || (self.at(at) == last && restored(&self.pieces[last]))
        {
            return Ok(false);
        }
        let suffix = domain
            .rmatch_indices('.')
            .nth(1)
            .map_or(domain, |(pos, _)| &domain[pos + 1..]);
        if !check(Check::Suffix(suffix))?
            && !suffix.rsplit('.').next().unwrap().chars().all(digit)
            && !self.cuttable(domain_start, end)
        {
            return Ok(false);
        }
        if check(Check::Original(&domain.to_lowercase()))? {
            return Ok(false);
        }
        let Some(host) = self.written(domain_start, end) else {
            return Ok(true);
        };
        Ok(!check(Check::Own(&readers.markdown(&host, false).0))?)
    }

    fn emails<E>(
        &self,
        links: &BareLinks,
        readers: &LinkReaders,
        decoded: Option<(&str, &[usize])>,
        previous: &[Range],
        check: &mut impl FnMut(Check<'_>) -> Result<bool, E>,
    ) -> Result<Vec<Range>, E> {
        let text = decoded.map_or(self.text.as_str(), |(text, _)| text);
        let map = |i: usize| decoded.map_or(i, |(_, positions)| positions[i]);
        let decoded_chars = decoded.map(|_| text.chars().collect::<Vec<_>>());
        let chars = decoded_chars.as_deref().unwrap_or(&self.chars);
        let mut out = vec![];
        for (at, gfm, mut fuzzy, run, domains) in links.emails(text) {
            if fuzzy > run
                && decoded.is_none()
                && run > 0
                && (self.reverted(run - 1, previous) || self.reverted(run - 1, &out))
            {
                fuzzy = run;
            }
            let name = map(fuzzy.min(gfm));
            if name >= map(at) || self.next[self.at(name)] > self.at(map(at) - 1) {
                continue;
            }
            let mut candidates = vec![];
            for (loose, end, tld) in domains {
                let start = if !loose {
                    gfm
                } else if decoded.is_none() && fuzzy < at && (tld || self.cuttable(at + 1, end)) {
                    fuzzy
                } else {
                    continue;
                };
                if !candidates.contains(&(start, end)) {
                    candidates.push((start, end));
                }
            }
            for &(start, end) in &candidates {
                let domain = chars[at + 1..end].iter().collect::<String>();
                if self.foreign_email(
                    (map(start), map(at), map(at + 1), map(end)),
                    &domain,
                    readers,
                    check,
                )? {
                    let earliest = candidates.iter().map(|p| p.0).min().unwrap();
                    let latest = candidates.iter().map(|p| p.1).max().unwrap();
                    out.push((map(earliest), map(latest)));
                    break;
                }
            }
        }
        Ok(out)
    }

    // linkify-it interprets the first @ as the end of userinfo, browsers the last.
    fn userinfo<E>(
        &self,
        out: &mut Vec<Range>,
        check: &mut impl FnMut(Check<'_>) -> Result<bool, E>,
    ) -> Result<(), E> {
        static USER: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
            r"(?i)(?:(?:https?|ftp):)?//([^\s\x1c-\x1f@/\[\]()]{1,50})@(\[[^\]\s\x1c-\x1f/@\[]*\]|[^\s\x1c-\x1f/\\:?#@\[\]<>]+)"
        ).unwrap()
        });
        if !self.text.contains("//") || !self.text.contains('@') {
            return Ok(());
        }
        let offsets = Offsets::new(&self.text);
        for m in USER.captures_iter(&self.text) {
            let full = m.get(0).unwrap();
            let user = m.get(1).unwrap();
            if !self.text[full.end()..]
                .chars()
                .take_while(|&c| !space(c) && !"/?#\\".contains(c))
                .any(|c| c == '@')
            {
                continue;
            }
            if self.next[self.at(offsets.character(user.start()))]
                <= self.at(offsets.character(user.end()) - 1)
                && !check(Check::Original(
                    &m[2].trim_matches(['[', ']']).to_lowercase(),
                ))?
            {
                out.push((
                    offsets.character(full.start()),
                    offsets.character(full.end()),
                ));
            }
        }
        Ok(())
    }
}

pub fn protect<E>(
    mut pieces: Vec<Piece>,
    links: &BareLinks,
    readers: &LinkReaders,
    mut check: impl FnMut(Check<'_>) -> Result<bool, E>,
) -> Result<Option<Output>, E> {
    let mut counts = Counts::default();
    if !pieces.iter().any(restored) {
        return Ok(Some((pieces, counts)));
    }
    let mut layout = Layout::new(&pieces);
    let mut emails = vec![];
    if layout.text.contains(['\\', '&']) {
        let (text, map) = readers.markdown(&layout.text, true);
        if text != layout.text {
            emails = layout.emails(links, readers, Some((&text, &map)), &[], &mut check)?;
            emails.sort_unstable();
        }
    }
    if layout.text.contains('@') {
        let raw = layout.emails(links, readers, None, &emails, &mut check)?;
        emails.extend(raw);
        layout.userinfo(&mut emails, &mut check)?;
    }
    if !emails.is_empty() {
        emails.sort_unstable();
        drop(layout);
        let Some(changed) = protect_links(pieces, emails) else {
            return Ok(None);
        };
        (pieces, counts) = changed;
        layout = Layout::new(&pieces);
    }
    let mut paths = vec![];
    for (start, host_end, end) in links.hosts(&layout.text) {
        let last = layout.at(end - 1);
        if layout.at(start) == last || layout.next[layout.at(host_end)] > last {
            continue;
        }
        let name = layout.chars[start..host_end].iter().collect::<String>();
        if check(Check::Original(&name.to_lowercase()))? {
            continue;
        }
        if let Some(raw) = layout.written(start, host_end)
            && check(Check::Own(&raw))?
        {
            continue;
        }
        paths.push((start, end));
    }
    if !paths.is_empty() {
        let Some((changed, delta)) = protect_links(pieces, paths) else {
            return Ok(None);
        };
        pieces = changed;
        for (name, value) in delta {
            *counts.entry(name).or_default() += value;
        }
    }
    Ok(Some((pieces, counts)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mapped_email_and_path_hide_distinct_marks() {
        let links = BareLinks::compile(r"[a-z]", "ru|com").unwrap();
        let readers = LinkReaders::from_tables(Default::default(), vec![]);
        let pieces = vec![
            ("🍃 ".into(), None, "🍃 ".into()),
            ("john".into(), Some("restored".into()), "<ACCOUNT_1>".into()),
            (
                r"\@mail.ru site.com/".into(),
                None,
                r"\@mail.ru site.com/".into(),
            ),
            ("иван".into(), Some("altered".into()), "<person_1>".into()),
        ];
        let (checked, delta) = protect(pieces, &links, &readers, |query| {
            Ok::<_, ()>(matches!(query, Check::Suffix("mail.ru")))
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            checked.iter().map(|row| row.0.as_str()).collect::<String>(),
            r"🍃 <ACCOUNT_1>\@mail.ru site.com/<person_1>"
        );
        assert_eq!(delta["restored"], -1);
        assert_eq!(delta["altered"], -1);
        assert_eq!(delta["foreign_links"], 2);
    }
}
