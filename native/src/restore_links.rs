//! Evaluate explicit links before substitution. The regexes with look-around,
//! backreferences and nested CSS/Markdown syntax are shared with stream framing.
use super::{Counts, Engine, Obj, Piece, merge, plain, unbracket};
use crate::text::{decimal, space};
use pyo3::{prelude::*, types::PySlice};
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock};
use unicode_normalization::UnicodeNormalization;

type Ranges = Vec<(usize, usize)>;

fn target(text: &str) -> String {
    text.trim_matches(|c| c <= ' ')
        .replace(['\t', '\r', '\n'], "")
}

fn starts(text: &str) -> usize {
    static START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)https?://|www\.").unwrap());
    START.find_iter(text).count()
}

fn split<'py>(
    pieces: Vec<Piece>,
    pattern: &Obj<'py>,
    mut handle: impl FnMut(&Obj<'py>, &str) -> PyResult<Option<(String, &'static str)>>,
) -> PyResult<Vec<Piece>> {
    let mut out = vec![];
    for (text, kind, raw) in pieces {
        if kind.is_some() {
            out.push((text, kind, raw));
            continue;
        }
        let mut position = 0;
        let mut byte = 0;
        let mut chars = text.chars();
        for found in pattern.call_method1("finditer", (&text,))?.try_iter()? {
            let found = found?;
            let group = found.get_item(0)?;
            let original = group.extract::<&str>()?;
            let Some((result, mark)) = handle(&found, original)? else {
                continue;
            };
            let (start, end) = found.call_method0("span")?.extract::<(usize, usize)>()?;
            for _ in position..start {
                chars.next();
            }
            if start > position {
                out.push(plain(&text[byte..text.len() - chars.as_str().len()]));
            }
            out.push((result, Some(mark.to_owned()), original.to_owned()));
            for _ in start..end {
                chars.next();
            }
            position = end;
            byte = text.len() - chars.as_str().len();
        }
        if byte < text.len() {
            out.push(plain(&text[byte..]));
        }
    }
    Ok(out)
}

impl<'py> Engine<'py> {
    fn readings<'a>(&'a self, text: &'a str, markdown: bool) -> impl Iterator<Item = String> + 'a {
        std::iter::once(text.to_owned()).chain(
            std::iter::once_with(move || {
                if text.contains('&') || markdown && text.contains('\\') {
                    self.grammar.readers.get().readings(text, markdown)
                } else {
                    vec![]
                }
            })
            .flatten(),
        )
    }

    fn hosts(&self, text: &str) -> PyResult<Vec<String>> {
        let mut hosts = vec![];
        for found in self
            .grammar
            .hosts
            .call_method1("finditer", (text,))?
            .try_iter()?
        {
            if let Some(host) = found?.get_item(1)?.extract::<Option<String>>()? {
                hosts.push(host);
            }
        }
        Ok(hosts)
    }

    fn mailto(&self, text: &str) -> PyResult<Option<usize>> {
        let found = self.grammar.mailto.call_method1("search", (text,))?;
        if found.is_none() {
            return Ok(None);
        }
        let end = found.call_method0("end")?.extract::<usize>()?;
        Ok(Some(
            text.char_indices().nth(end).map_or(text.len(), |(i, _)| i),
        ))
    }

    fn all_ours(&self, text: &str, markdown: bool) -> PyResult<bool> {
        for reading in self.readings(text, markdown) {
            let address = target(&reading);
            let mailto = self.mailto(&address)?;
            if let Some(end) = mailto
                && !self.lookup.table.contains(&address[end..])?
            {
                return Ok(false);
            }
            let hosts = self.hosts(&address)?;
            if hosts.is_empty() && self.base && mailto.is_none() {
                return Ok(false);
            }
            for host in hosts {
                if !host.contains('\0') && !self.own(&host)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    // Substitutions may change where a URL parser places the end of the host.
    // The restored version may not introduce any additional destination.
    fn destinations(
        &self,
        text: &str,
        markdown: bool,
        exact: bool,
        expand: bool,
    ) -> PyResult<HashSet<String>> {
        let mut out = HashSet::new();
        for reading in self.readings(text, markdown) {
            for host in self.hosts(&reading.replace(['\t', '\r', '\n'], ""))? {
                if !host.is_empty() && !host.contains('\0') {
                    let value = if expand {
                        self.inner(&host, exact)?
                    } else {
                        host
                    };
                    out.insert(value.to_lowercase().split(' ').next().unwrap().to_owned());
                }
            }
        }
        Ok(out)
    }

    fn same(&self, text: &str, restored: &str, markdown: bool, exact: bool) -> PyResult<bool> {
        if text == restored {
            return Ok(true);
        }
        if self.mailto(restored)?.is_some() && self.mailto(text)?.is_none() {
            return Ok(false);
        }
        let after = self.destinations(restored, markdown, exact, false)?;
        Ok(after.is_subset(&self.destinations(text, markdown, exact, true)?))
    }

    fn request_hosts(&self, restored: &str, markdown: bool, css: bool) -> PyResult<bool> {
        for reading in self.readings(restored, markdown) {
            let address = target(&reading);
            if self.mailto(&address)?.is_some() || css && address.contains('\\') {
                return Ok(false);
            }
            let hosts = self.hosts(&address)?;
            if hosts.is_empty() {
                return Ok(false);
            }
            for host in hosts {
                if !host.is_empty()
                    && !host.contains('\0')
                    && !self.original(&unbracket(&host).to_lowercase())?
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    // Single-label comments and local paths do not point to an external
    // destination. Browsers can interpret numeric names as IPv4 addresses.
    fn nowhere(&self, text: &str) -> PyResult<bool> {
        let text = text.nfkc().collect::<String>();
        if text.contains(['%', '。', '@', '['])
            || text
                .match_indices('.')
                .any(|(i, _)| !text[..i].ends_with('\\'))
        {
            return Ok(false);
        }
        let hosts = self
            .grammar
            .hosts
            .call_method1("findall", (text,))?
            .extract::<Vec<String>>()?;
        Ok(hosts.len() <= 1
            && !hosts.iter().any(|host| {
                (!host.is_empty() && host.chars().all(decimal))
                    || host
                        .strip_prefix("0x")
                        .or_else(|| host.strip_prefix("0X"))
                        .is_some_and(|s| s.chars().all(|c| c.is_ascii_hexdigit()))
            }))
    }

    fn argument(&self, m: &Obj<'py>, outside: &mut Option<Ranges>) -> PyResult<bool> {
        let text = m.getattr("string")?;
        let start = m.call_method0("start")?.extract::<usize>()?;
        let before = text.get_item(PySlice::new(
            text.py(),
            start.saturating_sub(64) as isize,
            start as isize,
            1,
        ))?;
        if !before
            .extract::<&str>()?
            .trim_end_matches(space)
            .ends_with(['(', ','])
        {
            return Ok(false);
        }
        if outside.is_none() {
            *outside = Some(self.grammar.arguments.call1((text,))?.extract()?);
        }
        let spans = outside.as_ref().unwrap();
        let count = spans.partition_point(|(s, _)| *s <= start);
        Ok(count > 0 && start < spans[count - 1].1)
    }

    fn nested(&self, found: Obj<'py>, stylesheet: bool, depth: usize) -> PyResult<bool> {
        let mut outside = None;
        for m in found.try_iter()? {
            let m = m?;
            if stylesheet && m.get_item("stylesheet")?.is_truthy()?
                || self.foreign(
                    &m,
                    m.get_item(0)?.extract::<&str>()?,
                    &mut outside,
                    depth + 1,
                )?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn foreign(
        &self,
        m: &Obj<'py>,
        raw: &str,
        outside: &mut Option<Ranges>,
        depth: usize,
    ) -> PyResult<bool> {
        static STYLE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)<style(?:[^\p{L}\p{N}_]|\z)").unwrap());
        static SRCDOC: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)(?:^|[^\p{L}\p{N}_])srcdoc[\s\x1c-\x1f]*=").unwrap());
        if depth > 32 {
            return Ok(self.inner(raw, false)? != raw);
        }
        let group = m.getattr("lastgroup")?;
        let field = group.extract::<&str>()?;
        if field == "stylesheet" {
            let body = &raw[1..];
            if STYLE.is_match(body) {
                return Ok(self.inner(body, false)? != body);
            }
            for reading in self.readings(body, false) {
                if self.nested(
                    self.grammar.link.call_method1("finditer", (reading,))?,
                    true,
                    depth,
                )? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if field == "attr" && self.allow_arguments && self.argument(m, outside)? {
            let start = m.call_method1("start", ("attr",))?;
            let end = m.call_method1("end", ("attr",))?;
            return self.nested(
                self.grammar
                    .link
                    .call_method1("finditer", (m.getattr("string")?, start, end))?,
                false,
                depth,
            );
        }
        let value = m.get_item(field)?;
        let target = value.extract::<&str>()?;
        let attr = m
            .get_item("name")?
            .extract::<Option<String>>()?
            .unwrap_or_default()
            .to_lowercase();
        let css = matches!(field, "css" | "imp" | "cssu" | "set") || attr == "style";
        if attr == "srcdoc" {
            return Ok(self.inner(raw, false)? != raw);
        }
        let bare = matches!(field, "url" | "dq" | "sq");
        let markdown = bare || matches!(field, "md" | "ref" | "dest");
        let checked = !css || !self.readings(raw, false).any(|s| s.contains('\\'));
        if markdown
            && !bare
            && self
                .grammar
                .nested
                .call_method1("search", (target,))?
                .is_truthy()?
            && (SRCDOC.is_match(target) || self.readings(target, false).any(|s| s.contains('\\')))
        {
            return Ok(self.inner(raw, false)? != raw);
        }
        if checked
            && self.all_ours(target, markdown)?
            && self.same(target, &self.inner(target, false)?, markdown, false)?
        {
            return Ok(false);
        }
        let restored = self.inner(raw, false)?;
        if restored == raw {
            return Ok(false);
        }
        if checked {
            let inner;
            let resolved = if target == raw {
                &restored
            } else {
                inner = self.inner(target, false)?;
                &inner
            };
            if self.request_hosts(resolved, markdown, css)? {
                return Ok(false);
            }
        }
        if bare
            && ["//", "/\\", "\\/", "\\\\"]
                .iter()
                .any(|prefix| target.starts_with(prefix))
        {
            for reading in self.readings(&restored, false) {
                if !self.nowhere(&reading)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        Ok(true)
    }

    fn prose(&self, word: &str) -> PyResult<bool> {
        if !word.contains(['\\', '&'])
            || starts(&self.grammar.readers.get().markdown(word, false).0) <= starts(word)
        {
            return Ok(false);
        }
        let restored = self.inner(word, false)?;
        Ok(restored != word
            && !(self.all_ours(word, true)? && self.same(word, &restored, true, false)?)
            && !self.request_hosts(&restored, true, false)?)
    }

    pub(super) fn protect(&self, pieces: Vec<Piece>, counts: &mut Counts) -> PyResult<Vec<Piece>> {
        static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^ \t\r\n]+").unwrap());
        let mut tags = None;
        let mut source = None;
        let pieces = split(pieces, &self.grammar.link, |m, raw| {
            let text = m.getattr("string")?;
            if source.as_ref().is_none_or(|old: &Obj<'_>| !old.is(&text)) {
                tags = None;
                source = Some(text);
            }
            if self.foreign(m, raw, &mut tags, 0)? {
                *counts.entry("foreign_links").or_default() += 1;
                return Ok(Some((raw.to_owned(), "foreign_link")));
            }
            Ok(None)
        })?;
        let mut out = vec![];
        for piece in pieces {
            if piece.1.is_some() || !piece.0.contains(['\\', '&']) {
                out.push(piece);
                continue;
            }
            let mut last = 0;
            for m in WORD.find_iter(&piece.0) {
                let word = m.as_str();
                if self.prose(word)? {
                    if last < m.start() {
                        out.push(plain(&piece.0[last..m.start()]));
                    }
                    out.push((
                        word.to_owned(),
                        Some("foreign_link".to_owned()),
                        word.to_owned(),
                    ));
                    *counts.entry("foreign_links").or_default() += 1;
                    last = m.end();
                }
            }
            if last < piece.0.len() {
                out.push(plain(&piece.0[last..]));
            }
        }
        Ok(out)
    }

    pub(super) fn guarded(
        &self,
        pieces: Vec<Piece>,
        guard: &Obj<'py>,
        links: bool,
        counts: &mut Counts,
    ) -> PyResult<Vec<Piece>> {
        split(pieces, &self.grammar.address, |_, raw| {
            let mut address = raw.replace(['\t', '"', '\''], "");
            if self
                .grammar
                .start
                .call_method1("match", (&address,))?
                .is_none()
            {
                address = format!("//{}", address.strip_prefix("mailto:").unwrap_or(&address));
            }
            let mut any = false;
            let mut known = true;
            'readings: for reading in self.readings(&address, true) {
                for host in self.hosts(&reading)? {
                    any = true;
                    if !self.known(&host, guard)? {
                        known = false;
                        break 'readings;
                    }
                }
            }
            if any && known && self.same(&address, &self.inner(&address, true)?, true, true)? {
                return Ok(None);
            }
            let (checked, mut delta) = self.substitute(vec![plain(raw)], false, true)?;
            let held = delta.remove("held").unwrap_or(0);
            if held == 0 {
                return Ok(None);
            }
            guard.setattr("held", guard.getattr("held")?.extract::<i64>()? + held)?;
            if links {
                *counts.entry("foreign_links").or_default() += 1;
                Ok(Some((raw.to_owned(), "foreign_link")))
            } else {
                merge(counts, delta);
                Ok(Some((self.join(checked)?, "held")))
            }
        })
    }
}
