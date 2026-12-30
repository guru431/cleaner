//! Bare links and email addresses in restored text. Keep reader-specific
//! candidate boundaries; a host still has to pass the chat's ownership checks.
use crate::text::{decimal, word};
#[cfg(feature = "python")]
use pyo3::prelude::*;
use regex::Regex;

pub type Candidate = (usize, usize, usize);
pub type Email = (usize, usize, usize, usize, Vec<(bool, usize, bool)>);

#[cfg_attr(feature = "python", pyclass(frozen, module = "_cleaner_core"))]
pub struct BareLinks {
    letter: Regex,
    tld: Regex,
}

fn name_start(s: &[char], start: usize, dot: usize) -> Option<usize> {
    let mut valid = start == 0 || !matches!(s[start - 1], ':' | '/' | '\\' | '@');
    if start > 0 && s[start - 1] == '_' {
        let mut first = start - 1;
        while first > 0 && s[first - 1] == '_' {
            first -= 1;
        }
        valid = first == 0 || !word(s[first - 1]);
    }
    for i in start..dot {
        let c = s[i];
        if matches!(c, '$' | '+' | '=' | '^' | '\x60' | '|')
            || c == '~' && i > start && s[i - 1] == '~'
        {
            valid = true;
        } else if valid && !matches!(c, '.' | '-') {
            return Some(i);
        } else {
            valid = false;
        }
    }
    None
}

fn local(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')
}

fn email_starts(s: &[char], at: usize) -> Candidate {
    let mut gfm = at;
    while gfm > 0 && local(s[gfm - 1]) {
        gfm -= 1;
    }
    let mut run = gfm;
    while run > 0 && (local(s[run - 1]) || ";:&=$,\"".contains(s[run - 1])) {
        run -= 1;
    }
    let mut start = run;
    if run > 0 && s[run - 1] == '@' && (run < 2 || s[run - 2] != '\\') {
        start = (run..at)
            .find(|&i| matches!(s[i], '"' | '_' | '&'))
            .map_or(at, |i| i + 1);
    }
    (gfm, start, run)
}

fn starts_link(s: &[char], pos: usize) -> bool {
    if pos > 0
        && (s[pos - 1].is_ascii_alphanumeric() || matches!(s[pos - 1], 'İ' | 'ı' | 'ſ' | 'K'))
    {
        return false;
    }
    ["www.", "http://", "https://", "ftp://"]
        .iter()
        .any(|prefix| {
            pos + prefix.len() <= s.len()
                && s[pos..]
                    .iter()
                    .zip(prefix.chars())
                    .all(|(&c, b)| c.eq_ignore_ascii_case(&b) || c == 'ſ' && b == 's')
        })
}

fn domain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// GFM takes the entire run (possibly starting with a dot), while marked
/// backtracks to a letter/digit never immediately followed by '-' or '_'.
fn ascii_domains(s: &[char], start: usize) -> (Option<usize>, Option<usize>) {
    let dot = s.get(start) == Some(&'.');
    let mut pos = start + usize::from(dot);
    let mut first = true;
    let mut marked = None;
    let mut active = !dot;
    loop {
        let begin = pos;
        while pos < s.len() && domain_char(s[pos]) {
            pos += 1;
        }
        if begin == pos {
            return (None, None);
        }
        if !first && active {
            if s[pos - 1].is_ascii_alphanumeric() {
                marked = Some(pos);
            } else {
                if let Some(i) = (begin..pos - 1)
                    .rev()
                    .find(|&i| s[i].is_ascii_alphanumeric() && s[i + 1].is_ascii_alphanumeric())
                {
                    marked = Some(i + 1);
                }
                active = false;
            }
        }
        first = false;
        if s.get(pos) != Some(&'.') || !s.get(pos + 1).is_some_and(|&c| domain_char(c)) {
            break;
        }
        pos += 1;
    }
    (Some(pos), marked)
}

impl BareLinks {
    pub fn compile(letter: &str, tld: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            letter: Regex::new(&format!(r"\A{letter}\z"))?,
            tld: Regex::new(&format!(r"(?i)\A(?:{tld})\z"))?,
        })
    }

    fn label(&self, c: char) -> bool {
        c == '-'
            || if c.is_ascii() {
                c.is_ascii_alphanumeric() || matches!(c, '$' | '+' | '=' | '^' | '\x60' | '|' | '~')
            } else {
                self.letter.is_match(c.encode_utf8(&mut [0; 4]))
            }
    }

    fn suffix(&self, s: &[char]) -> bool {
        s.len() <= 63
            && self.tld.is_match(
                &s.iter()
                    .map(|&c| if matches!(c, 'İ' | 'ı') { 'i' } else { c })
                    .collect::<String>(),
            )
    }

    pub fn hosts(&self, text: &str) -> Vec<Candidate> {
        let s: Vec<_> = text.chars().collect();
        let mut links = vec![];
        let mut at = 0;
        let mut end = 0;
        while at < s.len() {
            let start = at;
            while at < s.len() && (self.label(s[at]) || s[at] == '.') {
                at += 1;
            }
            let mut host = at;
            at += 1;
            while host > start && s[host - 1] == '.' {
                host -= 1;
            }
            let mut pos = host;
            if s.get(pos) == Some(&':') {
                pos += 1;
                if !s.get(pos).is_some_and(|&c| decimal(c)) {
                    continue;
                }
                while pos < s.len() && decimal(s[pos]) {
                    pos += 1;
                }
            }
            if !matches!(s.get(pos), Some('/' | '?' | '#')) {
                continue;
            }
            let Some(dot) = (start..host).rev().find(|&i| s[i] == '.') else {
                continue;
            };
            let Some(begin) = name_start(&s, start, dot) else {
                continue;
            };
            if s[dot - 1] == '.' || !self.suffix(&s[dot + 1..host]) {
                continue;
            }
            if end <= host {
                end = pos + 1;
                while end < s.len()
                    && !s[end].is_whitespace()
                    && !matches!(s[end],'<'|'>'|'｜'|'\x00'..='\x1f'|'\x7f'..='\u{9f}')
                {
                    end += 1;
                }
            }
            links.push((begin, host, end));
        }
        links
    }

    fn domains(
        &self,
        s: &[char],
        at: usize,
        gfm: usize,
        output: &mut Vec<(bool, usize, bool)>,
    ) -> usize {
        let (whole, marked) = ascii_domains(s, at + 1);
        let mut reach = at;
        for end in [whole, marked].into_iter().flatten() {
            reach = reach.max(end);
            if gfm < at && s[gfm..end].contains(&'.') {
                output.push((false, end, true));
            }
        }
        let mut i = at + 1;
        while i < s.len() && self.label(s[i]) {
            i += 1;
        }
        if i == at + 1 {
            return reach;
        }
        let mut last = None;
        while s.get(i) == Some(&'.') && s.get(i + 1).is_some_and(|&c| self.label(c)) {
            i += 1;
            last = Some(i);
            while i < s.len() && self.label(s[i]) {
                i += 1;
            }
        }
        if let Some(start) = last {
            let tld = &s[start..i];
            output.push((
                true,
                i,
                self.suffix(tld) || tld.iter().all(|&c| super::digit(c)),
            ));
            reach = reach.max(i);
        }
        reach
    }

    pub fn emails(&self, text: &str) -> Vec<Email> {
        let s: Vec<_> = text.chars().collect();
        let mut rows = vec![];
        for (at, &c) in s.iter().enumerate() {
            if c != '@'
                || at + 1 == s.len()
                || !self.label(s[at + 1]) && !matches!(s[at + 1], '.' | '_')
            {
                continue;
            }
            let (gfm, start, run) = email_starts(&s, at);
            if run == at {
                continue;
            }
            let mut domains = vec![];
            let reach = self.domains(&s, at, gfm, &mut domains);
            let stop = (reach + 3).min(s.len());
            let mut cuts = vec![];
            if let Some(cut) = (at + 1..stop).find(|&i| starts_link(&s[..stop], i)) {
                cuts.push(cut);
            }
            if let Some(cut) = (at + 1..reach).find(|&i| s[i] == '\x60') {
                cuts.push(cut);
            }
            if let Some(cut) =
                (at + 1..reach.saturating_sub(1)).find(|&i| s[i] == '~' && s[i + 1] == '~')
            {
                cuts.push(cut);
            }
            cuts.sort_unstable();
            cuts.dedup();
            for cut in cuts {
                self.domains(&s[..cut], at, gfm, &mut domains);
            }
            if !domains.is_empty() {
                rows.push((at, gfm, start, run, domains));
            }
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_urls_and_mail_boundaries() {
        let links = BareLinks::compile(r"[a-z]", "ru|com").unwrap();
        assert_eq!(links.hosts("x.ru/y $a.com#b"), [(0, 4, 6), (8, 13, 15)]);
        let rows = links.emails("user@evil.dev_");
        assert_eq!(
            rows[0].4,
            [(false, 14, true), (false, 12, true), (true, 13, false)]
        );
    }
}
