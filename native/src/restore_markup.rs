//! Build the markup grammar used by both complete answers and streamed
//! previews. Python's regex engine still handles atomic groups, look-around
//! and backreferences. Preserve its Unicode database for the linkify ranges.
use crate::entities::{links::BareLinks, readers::LinkReaders};
use crate::restore::{CLOSE, OPEN, TYPES};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyString};
use std::fmt::Write;

type Obj<'py> = Bound<'py, PyAny>;

// Backreferences and lookarounds are evaluated by the same Python regex
// engine as the rest of the answer markup. Share names and delimiters with
// the native scanner that reserves existing labels during sanitization.
#[pyfunction]
fn label_patterns(py: Python<'_>) -> PyResult<[Obj<'_>; 4]> {
    let regex = py.import("re")?;
    let compile = regex.getattr("compile")?;
    let flags = regex.getattr("IGNORECASE")?;
    let mut names: Vec<_> = TYPES.split('|').collect();
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    let names = names.join("|").replace('_', r"\\?_");
    let shape = r"<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\]";
    let wrapped = format!(
        r"(?:<|{OPEN}|\[\[)(?P<type>[a-zA-Z]+(?:_[a-zA-Z]+)*)_(?P<num>\d+)(?:>|{CLOSE}|\]\])"
    );
    let damaged = format!(r"(?<!\[)\[(?:{names})[_-]\d+\](?!\])|<(?:{names})-\d+>");
    let tolerant = format!(
        r"(?:(?P<open>\\?<|{OPEN}|\\?\[\\?\[)\s*|(?<![\w<\[]))(?P<type>(?ai:{names}))\s*\\?_\s*(?P<num>\d+)(?!\d)(?:\s*(?P<close>\\?>|{CLOSE}|\\?\]\\?\])|(?!\w))"
    );
    Ok([
        compile.call1((shape, &flags))?,
        compile.call1((wrapped,))?,
        compile.call1((damaged, flags))?,
        compile.call1((tolerant,))?,
    ])
}

// CSS Syntax 3 permits a literal, a simple escape for a non-hex digit,
// or up to six hex digits with an optional space (CRLF counts as one).
// Prefixes ending in such a space also have to block a streaming cut.
fn css_name(name: &str, prefix: bool) -> String {
    let mut matched = String::new();
    let mut partial = Vec::new();
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        let upper = ch.to_ascii_uppercase();
        let code = if upper == lower {
            format!("{:x}", lower as u32)
        } else {
            format!("{:x}|{:x}", upper as u32, lower as u32)
        };
        if prefix {
            partial.push(format!(
                r"{matched}\\0{{0,4}}(?:{code})(?:\r\n|[ \t\r\n\f])"
            ));
        }
        let literal = if ch == '-' {
            r"\-".to_owned()
        } else {
            ch.to_string()
        };
        let mut escaped =
            format!(r"\\(?:0000(?:{code})|0{{0,3}}(?:{code})(?![0-9a-f]))(?:\r\n|[ \t\r\n\f])?");
        if !lower.is_ascii_hexdigit() {
            write!(escaped, r"|\\{literal}").expect("write to string");
        }
        write!(matched, "(?:{literal}|{escaped})").expect("write to string");
    }
    if prefix {
        format!("(?:{})", partial.join("|"))
    } else {
        matched
    }
}

fn nested_markup(item: &str, css: bool) -> String {
    let mut level = if css {
        format!("(?>{item})*+")
    } else {
        format!("{item}*+")
    };
    // These are hard bounds on the grammar size. A deeper or unfinished
    // target is treated as protected up to the end of the enclosing text.
    for _ in 0..if css { 4 } else { 32 } {
        level = if css {
            format!(r"(?>{item}|[(\[{{]{level}[)\]}}])*+")
        } else {
            format!(r"(?>{item}|\({level}\))*+")
        };
    }
    level
}

fn fuzzy_ranges(category: &Obj<'_>) -> PyResult<String> {
    let mut ranges = String::new();
    let mut first = None;
    for code in 0x80..0x10000 {
        let Some(ch) = char::from_u32(code) else {
            continue;
        };
        let class = category.call1((ch,))?;
        let name = class.extract::<&str>()?;
        if name.starts_with(['P', 'Z']) || name == "Cc" {
            first.get_or_insert(ch);
        } else if let Some(start) = first.take() {
            let stop = char::from_u32(code - 1)
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid Unicode range"))?;
            write!(ranges, "{start}-{stop}").expect("write to string");
        }
    }
    Ok(ranges)
}

// Ignore label brackets. A quote inside a tag can keep '>' inside an
// attribute. Do not treat calls there as code arguments.
pub(super) fn outside_tags<'py>(
    text: &Obj<'py>,
    tolerant: &Obj<'py>,
    shape: &Obj<'py>,
) -> PyResult<Vec<(usize, usize)>> {
    let mut chars: Vec<_> = text.extract::<&str>()?.chars().collect();
    let mut masked = text.clone();
    for (i, pattern) in [tolerant, shape].iter().enumerate() {
        let mut changed = false;
        for hit in pattern.call_method1("finditer", (&masked,))?.try_iter()? {
            let (start, end): (usize, usize) = hit?.call_method0("span")?.extract()?;
            chars
                .get_mut(start..end)
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid label"))?
                .fill('x');
            changed = true;
        }
        if i == 0 && changed {
            masked = PyString::new(text.py(), &chars.iter().collect::<String>()).into_any();
        }
    }
    let mut at = chars.iter().position(|&c| c == '<').unwrap_or(chars.len());
    let mut outside = vec![(0, at)];
    while at < chars.len() {
        if chars[at] != '<' {
            at += 1;
            continue;
        }
        at += 1;
        while at < chars.len() && !matches!(chars[at], '<' | '>' | '"' | '\'') {
            at += 1;
        }
        if chars.get(at) == Some(&'>') {
            at += 1;
            let start = at;
            while at < chars.len() && !matches!(chars[at], '<' | '"' | '\'') {
                at += 1;
            }
            outside.push((start, at));
        }
    }
    Ok(outside)
}

// Special schemes can omit slashes or use backslashes. In a relative
// URL accept mixed separators except after a possible file path prefix.
const START: &str = concat!(
    r"(?:(?<![\w+.-])(?:https?|wss?|ftp):|(?<![\w+.-])file:[/\\]{2}|",
    r"[a-z][a-z0-9+.-]{0,31}://|(?<![/\\])(?://|(?<![\w.:%-])[/\\]{2})|www\.)"
);
const END: &str = r#"[^\s\"'`.,;:!?)\]}]"#;
const CSS_ITEM: &str = concat!(
    r#"\"(?:\\[\s\S]|[^\\\"])*(?:\"|\Z)|'(?:\\[\s\S]|[^\\'])*(?:'|\Z)|/\*[\s\S]*?(?:\*/|\Z)"#,
    r#"|\\[\s\S]|[^\\()\[\]{}\"']"#,
);
const ATTRIBUTES: &str = "href|src|srcset|imagesrcset|attributionsrc|action|formaction|poster|data|background|cite|ping|style|content|srcdoc";
const REF_PREFIX: &str = r"(?m:^)(?:[ ]{0,3}(?:>|[-+*]|\d{1,9}[.)])[ \t]*+)*+[ ]{0,3}\[";
const REF_LABEL: &str = r"(?:\\[^\r\n]|[^\]\\\r\n]|\r?\n(?![ \t]*\r?\n)){0,999}+";
const REF_BREAK: &str = r"[ \t]*\r?\n(?:[ \t]*+>)*+";
// linkify-it 5 (markdown-it 14, including VS Code). Its implicit host
// list is narrower than the public suffix list and includes .py and .md.
const TLD: &str = concat!(
    r"biz|com|edu|gov|net|org|pro|web|xxx|aero|asia|coop|info|museum|name|shop|рф|xn--[a-z0-9-]{1,59}",
    r"|a[cdefgilmnoqrstuwxz]|b[abdefghijmnorstvwyz]|c[acdfghiklmnoruvwxyz]|d[ejkmoz]|e[cegrstu]|f[ijkmor]",
    r"|g[abdefghilmnpqrstuwy]|h[kmnrtu]|i[delmnoqrst]|j[emop]|k[eghimnprwyz]|l[abcikrstuvy]|m[acdeghklmnopqrstuvwxyz]",
    r"|n[acefgilopruz]|om|p[aefghklmnrstwy]|qa|r[eosuw]|s[abcdeghijklmnortuvxyz]|t[cdfghjklmnortvwz]|u[agksyz]",
    r"|v[aceginu]|w[fs]|y[et]|z[amw]"
);

#[pyclass(frozen, get_all, module = "_cleaner_core")]
struct Markup {
    link: Py<PyAny>,
    nested: Py<PyAny>,
    address: Py<PyAny>,
    shape: Py<PyAny>,
    tolerant: Py<PyAny>,
    readers: Py<LinkReaders>,
    bare: Py<BareLinks>,
    suffix: Py<PyAny>,
    limit: Py<PyAny>,
    opener: Py<PyAny>,
    reference: Py<PyAny>,
    style_end: Py<PyAny>,
    target: Py<PyAny>,
    tail: Py<PyAny>,
}

#[pymethods]
impl Markup {
    #[new]
    fn new(
        py: Python<'_>,
        labels: &Obj<'_>,
        suffix: Py<PyAny>,
        limit: Py<PyAny>,
    ) -> PyResult<Self> {
        let shape = labels.getattr("SHAPE")?;
        let label = shape.getattr("pattern")?.extract::<String>()?;
        let nested = nested_markup(r"(?:\\[^\r\n]|[^\\()\r\n])", false);
        let angle = format!(r"[ \t]*+<(?:\\[^\r\n]|{label}|[^\\<>\r\n])*+>");
        let md = format!(r"(?>{angle}{nested}|(?![ \t]*<){nested})");
        let reference = format!(r"{REF_PREFIX}{REF_LABEL}\]:");
        let start = format!(r"{reference}(?:{REF_BREAK})?[ \t]*");
        let url = css_name("url", false);
        let import = format!("@{}", css_name("import", false));
        let webkit = css_name("-webkit-", false);
        let set = format!(
            "(?:(?:{webkit})?{}|{})",
            css_name("image-set", false),
            css_name("src", false)
        );
        let css = nested_markup(CSS_ITEM, true);

        // Quoted attributes can span lines. In unquoted ones the '>' of a
        // placeholder may disappear on restoration. CSS strings, comments
        // and incomplete parentheses extend to the end of the response.
        // Atomic repetitions keep unclosed @import comments linear.
        let link = [
            format!(r"\]\((?P<md>{md}(?=\))|[^\r\n]*)(?:\)|(?=[\r\n]|\Z))"),
            r"(?P<stylesheet><style\b[^>]*>[\s\S]*?(?:</style\s*>|\Z))".to_owned(),
            format!(r"{start}(?:<(?P<ref>[^\r\n]*)>|(?P<dest>[^\x00-\x20<][^\x00-\x20]*))"),
            format!(r#"(?<![\w-])(?P<name>{ATTRIBUTES})\s*=\s*(?:(?P<quote>[\"'])(?P<attr>[\s\S]*?)(?P=quote)|(?P<unquoted>[^\t\n\f\r \"'][^\t\n\f\r ]*))"#),
            format!(r#"(?<![\w-]){url}\(\s*(?P<cq>[\"'])(?P<css>(?:\\[\s\S]|[^\\])*?)(?:(?P=cq)|\Z)"#),
            format!(r#"{import}(?P<imp>(?>\s|/\*[\s\S]*?(?:\*/|\Z))*+(?:\"(?:\\[\s\S]|[^\\\"])*+|'(?:\\[\s\S]|[^\\'])*+)?)"#),
            format!(r#"(?<![\w-]){url}\((?P<cssu>(?:\\[\s\S]|[^\\()\"'])*+)(?:\)|\Z)"#),
            format!(r"(?<![\w-]){set}\((?P<set>{css}(?=[)\]}}])|[\s\S]*)"),
            format!(r#"(?P<mailto>mailto:[^\s\"']*{END})"#),
            format!(r#"(?<=\")(?P<dq>{START}[^\s\"]*{END})"#),
            format!(r"(?<=')(?P<sq>{START}[^\s']*{END})"),
            format!(r"(?P<url>{START}\S*{END})"),
        ].join("|");
        let opener = format!(
            r#"(?<![\w-])(?:{ATTRIBUTES})\s*=\s*(?P<quote>[\"'])|\]\(|(?P<stylesheet><style\b)|{start}<|(?:{url}|{set})\(|(?P<imp>{import})"#
        );
        let tail = format!(
            r"(?:(?<![\w-])(?P<attr>{ATTRIBUTES})\s*(?:(?P<equal>=)\s*)?|{REF_PREFIX}{REF_LABEL}|(?:{webkit})?{}|{}|{}|{}|@{})\Z",
            css_name("image-set", true),
            css_name("-webkit-image-set", true),
            css_name("url", true),
            css_name("src", true),
            css_name("import", true),
        );
        let ranges = fuzzy_ranges(&py.import("unicodedata")?.getattr("category")?)?;
        let letter =
            format!(r##"[^\s\x00-\x1f\x7f!\"#%&'()*,\-./:;<>?@\[\\\]_{{}}\uff5c{ranges}]"##);
        let name = format!(r"(?<!{letter})(?<![-.])(?:{letter}|-)*+(?:\.++(?:{letter}|-)++)++\.*+");
        // The guard checks a whole argument. Tabs can concatenate adjacent
        // parts of an address in a browser, newlines end this candidate.
        let address = format!(
            r"(?:{START}|mailto:|(?:{label})(?=@)|{name}(?=(?::\d++)?+[/?#]))\S*(?:\t+\S+)*"
        );
        let bare = BareLinks::compile(&letter, TLD)
            .map_err(|_| PyValueError::new_err("invalid bare URL pattern"))?;
        let names = py.import("html.entities")?.getattr("html5")?.extract()?;
        let unescape = py.import("html")?.getattr("unescape")?;
        let controls = (0..160)
            .map(|code| unescape.call1((format!("&#{code};"),))?.extract())
            .collect::<PyResult<_>>()?;
        let regex = py.import("re")?;
        let compile = regex.getattr("compile")?;
        let flags = regex.getattr("IGNORECASE")?;
        let insensitive = |pattern: &str| compile.call1((pattern, &flags)).map(Bound::unbind);
        Ok(Self {
            link: insensitive(&link)?,
            nested: insensitive(&format!(
                r"(?<![\w-])(?:(?:srcdoc|style)\s*=|(?:{url}|{set})\(|{import})"
            ))?,
            address: insensitive(&address)?,
            shape: shape.unbind(),
            tolerant: labels.getattr("TOLERANT")?.unbind(),
            readers: Py::new(py, LinkReaders::from_tables(names, controls))?,
            bare: Py::new(py, bare)?,
            suffix,
            limit,
            opener: insensitive(&opener)?,
            reference: compile.call1((reference,))?.unbind(),
            style_end: insensitive(r"</style\s*>")?,
            target: compile.call1((format!(r"\]\({md}\)"),))?.unbind(),
            tail: insensitive(&tail)?,
        })
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(label_patterns, m)?)?;
    m.add_class::<Markup>()
}
