//! Email, URL credentials and transliterated names. The scanner works on
//! UTF-8 bytes and publishes character positions for the original spelling.
use super::{Input, Range, word};

fn local_start(before: &str, ch: char) -> bool {
    let mut previous = before.chars().rev();
    let Some(left) = previous.next() else {
        return true;
    };
    if left == '\\' {
        return word(ch) || matches!(ch, '+' | '-');
    }
    if matches!(left, '\'' | '’') && previous.next().is_some_and(word) {
        return false;
    }
    if !word(left) && !matches!(left, '.' | '+' | '%' | '-') {
        return true;
    }
    // A percent escape may separate the previous field from the login.
    // %2B is part of the login, so it must not start another scan.
    before
        .as_bytes()
        .last_chunk::<3>()
        .is_some_and(|&[a, b, c]| {
            a == b'%'
                && b.is_ascii_hexdigit()
                && c.is_ascii_hexdigit()
                && !(b == b'2' && matches!(c, b'B' | b'b'))
        })
}

fn emails(input: &Input<'_>) -> Vec<Range> {
    let text = input.text;
    let local = re!(concat!(
        r"^(?:(?:[\p{L}\p{N}_]|%2[Bb])(?:['’][\p{L}\p{N}_])*|[.+-]|\\{1,2}\.)+",
        r"(?:\\?@|%40)"
    ));
    let domain = re!(concat!(
        r"^(?:[\p{L}\p{N}_-]+|<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\])",
        r"(?:\\{0,2}\.(?:[\p{L}\p{N}_-]+|<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\]))*"
    ));
    let mut out = vec![];
    let mut next = 0;
    for (i, c) in text.char_indices() {
        if i < next || !local_start(&text[..i], c) {
            continue;
        }
        let Some(login) = local.find(&text[i..]) else {
            continue;
        };
        let at = i + login.end();
        let Some(host) = domain.find(&text[at..]) else {
            continue;
        };
        if !host.as_str().contains('.') && !host.as_str().starts_with(['<', '[']) {
            continue;
        }
        next = at + host.end();
        out.push((input.position(i), input.position(next)));
    }
    out
}

fn logins(input: &Input<'_>) -> Vec<Range> {
    let text = input.text;
    let url = re!(concat!(
        r#"(?i)[a-zİı][a-zİı0-9+.-]{0,31}://([^\s\x1c-\x1f/:@?#"'<>]*)"#,
        r#"(?::[^\s\x1c-\x1f/?#"'<>]*)?@[\p{L}\p{N}_\[]"#
    ));
    let mut out = vec![];
    let mut from = 0;
    while let Some(caps) = url.captures_at(text, from) {
        let full = caps.get(0).unwrap();
        if text[..full.start()].ends_with(word) {
            from = full.start() + full.as_str().chars().next().unwrap().len_utf8();
            continue;
        }
        let login = caps.get(1).unwrap();
        out.push((input.position(login.start()), input.position(login.end())));
        from = full.end() - full.as_str().chars().next_back().unwrap().len_utf8();
    }
    out
}

pub(super) fn candidates(text: &str) -> (Vec<Range>, Vec<Range>) {
    if !text.contains('@') && !text.contains("%40") {
        return (vec![], vec![]);
    }
    let input = Input::new(text);
    let logins = if text.contains("://") {
        logins(&input)
    } else {
        vec![]
    };
    (emails(&input), logins)
}

pub(super) fn people(input: &Input<'_>) -> Vec<Range> {
    let names = re!(concat!(
        r"(?:(?i:фио|f[iİı]o|full[ _]name)[ \t]*[:=][ \t]*",
        r"([A-Z][a-z]{1,30}(?:[ \t]+[A-Z][a-z]{1,30}){1,2})",
        r"|([A-Z][a-z]{1,30}(?:[ \t]+[A-Z][a-z]{1,25}(?:ovich|evich|ovna|evna))?",
        r"[ \t]+[A-Z][a-z]{1,25}(?:ova?|eva?|skiy|skaya|enko)))",
        r"(?:[^\p{L}\p{N}_]|\z)"
    ));
    let mut out = vec![];
    let mut from = 0;
    while let Some(caps) = names.captures_at(input.text, from) {
        let start = caps.get(0).unwrap().start();
        if input.text[..start].ends_with(word) {
            from = start + caps[0].chars().next().unwrap().len_utf8();
            continue;
        }
        let name = caps.get(1).or_else(|| caps.get(2)).unwrap();
        out.push((input.position(name.start()), input.position(name.end())));
        from = name.end();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spelling_and_boundaries() {
        let text = r"🌿 %2Fи\.о'брайен%2Bя%40srv\.example a@<ORG_1> ssh://ivanov:123@host";
        let (mail, login) = candidates(text);
        let input = Input::new(text);
        assert_eq!(
            input.slice(mail[0]),
            Some(r"и\.о'брайен%2Bя%40srv\.example")
        );
        assert_eq!(input.slice(mail[1]), Some("a@<ORG_1>"));
        assert_eq!(input.slice(login[0]), Some("ivanov"));
        let names = Input::new("✨ ИМЯ Ivan Petrov, full name: John North");
        let found = people(&names);
        assert_eq!(names.slice(found[0]), Some("Ivan Petrov"));
        assert_eq!(names.slice(found[1]), Some("John North"));
    }
}
