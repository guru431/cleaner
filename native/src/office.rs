//! Streaming Office size estimates. Expat supplies one element at a time;
//! do not materialize the cells, a text tree or ranges of empty rows.
use crate::text::space;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;
type Attributes = HashMap<String, String>;
type Bounds = (u64, u64, u64, u64);

fn point(reference: &str, end: bool) -> Option<(u64, u64)> {
    static REF: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\$?([A-Za-z]*)\$?([0-9]*)$").unwrap());
    let m = REF.captures(reference)?;
    if m[1].is_empty() && m[2].is_empty() {
        return None;
    }
    let mut col = 0u64;
    for c in m[1].bytes() {
        col = col
            .checked_mul(26)?
            .checked_add(u64::from(c.to_ascii_uppercase() - b'@'))?;
    }
    let row = if m[2].is_empty() {
        if end { 1_048_576 } else { 1 }
    } else {
        m[2].parse().ok()?
    };
    if col == 0 {
        col = if end { 16_384 } else { 1 };
    }
    Some((row, col))
}

fn area((a, b, c, d): Bounds) -> u64 {
    c.saturating_sub(a)
        .saturating_add(1)
        .saturating_mul(d.saturating_sub(b).saturating_add(1))
}

#[derive(Default)]
struct Sheet {
    book: bool,
    visible: bool,
    row_depth: usize,
    cell_depth: usize,
    row: u64,
    column: u64,
    has_value: bool,
    formula: bool,
    cached: bool,
    in_value: bool,
    formatted: bool,
    bounds: Option<Bounds>,
}

impl Sheet {
    fn cover(&mut self, bounds: Bounds) {
        let (a, b, c, d) = self.bounds.unwrap_or(bounds);
        self.bounds = Some((
            a.min(bounds.0),
            b.min(bounds.1),
            c.max(bounds.2),
            d.max(bounds.3),
        ));
    }
}

#[derive(Default)]
#[cfg_attr(feature = "python", pyo3::pyclass(module = "_cleaner_core"))]
pub struct OfficeScan {
    kind: String,
    path: Vec<String>,
    skip: usize,
    counting: bool,
    chars: usize,
    sheet: Sheet,
    previous: u64,
    shown: u64,
    hidden: usize,
    uncached: usize,
    styles: HashSet<String>,
    columns: BTreeSet<u64>,
}

impl OfficeScan {
    pub fn new(kind: String) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    pub fn reset(&mut self, visible: bool) {
        self.previous = self.cells();
        self.sheet = Sheet {
            visible,
            ..Sheet::default()
        };
        self.path.clear();
        self.skip = 0;
        self.counting = false;
    }

    pub fn cells(&self) -> u64 {
        self.previous
            .saturating_add(self.sheet.bounds.map(area).unwrap_or_default())
    }

    pub fn start(&mut self, name: &str, attrs: &Attributes) -> Option<bool> {
        let local = name.rsplit(':').next()?;
        self.path.push(local.to_owned());
        let depth = self.path.len();
        let attr = |key: &str| attrs.get(key).map(String::as_str);
        if self.kind != "xlsx" {
            if self.skip != 0 {
                return Some(true);
            }
            if depth == 1 {
                if local
                    != if self.kind == "docx" {
                        "document"
                    } else {
                        "sld"
                    }
                {
                    return Some(false);
                }
                if matches!(attr("show"), Some("0" | "false")) {
                    self.skip = 1;
                }
            } else if local == "cNvPr" && matches!(attr("hidden"), Some("1" | "true")) {
                self.skip = depth.saturating_sub(2);
            } else if local == "ph" && matches!(attr("type"), Some("ftr" | "dt" | "sldNum")) {
                self.skip = depth.saturating_sub(3);
            } else if local == "t" {
                static DOC: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"^document/body(/sdt/sdtContent)*(/tbl/tr/tc)?/p(/hyperlink)?/r/t$")
                        .unwrap()
                });
                static SLIDE: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"^sld/cSld/spTree(/grpSp)*/sp/txBody/p/(r|fld)/t$").unwrap()
                });
                let paths = if self.kind == "docx" { &DOC } else { &SLIDE };
                self.counting = paths.is_match(&self.path.join("/"));
            }
            return Some(true);
        }
        let s = &mut self.sheet;
        if depth == 1 && local != "worksheet" {
            if local != "workbook" {
                return Some(false);
            }
            s.book = true;
        }
        if s.book {
            if local == "sheet" && attr("state").is_some_and(|v| v != "visible") {
                self.hidden += 1;
            }
        } else if s.row_depth > 0 && depth == s.row_depth + 1 {
            let (row, col) = if let Some(value) = attr("r") {
                point(value, false)?
            } else {
                (s.row, s.column.checked_add(1)?)
            };
            s.column = col;
            s.cover((row, col, row, col));
            s.cell_depth = depth;
            s.has_value = false;
            s.formula = false;
            s.cached = false;
            s.in_value = false;
            s.formatted =
                attr("t").unwrap_or("n") == "n" && self.styles.contains(attr("s").unwrap_or("0"));
        } else if s.cell_depth > 0 && local == "f" {
            s.formula = true;
        } else if s.cell_depth > 0 && matches!(local, "v" | "is") {
            s.has_value = true;
            s.in_value = local == "v";
        } else if local == "row" {
            s.row = if let Some(row) = attr("r") {
                let value = row.trim().parse::<f64>().ok()?;
                if !value.is_finite() || !(0.0..u64::MAX as f64).contains(&value) {
                    return None;
                }
                value as u64
            } else {
                s.row.checked_add(1)?
            };
            s.column = 0;
            s.row_depth = depth;
        } else if matches!(local, "mergeCell" | "hyperlink")
            && let Some(reference) = attr("ref")
        {
            let (first, last) = reference.split_once(':').unwrap_or((reference, reference));
            let (a, b) = point(first, false)?;
            let (c, d) = point(if last.is_empty() { first } else { last }, true)?;
            if a > c || b > d {
                return None;
            }
            s.cover((a, b, c, d));
            if s.visible && local == "mergeCell" {
                self.shown = self.shown.saturating_add(area((a, b, c, d)));
            }
        }
        Some(true)
    }

    pub fn text(&mut self, data: &str) {
        if self.counting {
            self.chars += data.chars().filter(|&ch| !space(ch)).count();
        }
        if self.sheet.cell_depth > 0 && self.sheet.in_value && !data.trim_matches(space).is_empty()
        {
            self.sheet.cached = true;
        }
    }

    pub fn end(&mut self, name: &str) {
        let depth = self.path.len();
        let s = &mut self.sheet;
        if s.cell_depth > 0 && name.rsplit(':').next() == Some("v") {
            s.in_value = false;
        }
        if depth == s.cell_depth {
            if s.visible {
                self.shown = self.shown.saturating_add(u64::from(s.has_value));
                self.uncached += usize::from(s.formula && !s.cached);
                if s.formatted && s.cached {
                    self.columns.insert(s.column);
                }
            }
            s.cell_depth = 0;
        } else if depth == s.row_depth {
            s.row_depth = 0;
        }
        if depth == self.skip {
            self.skip = 0;
        }
        self.path.pop();
        self.counting = false;
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl OfficeScan {
    #[new]
    fn init(kind: String) -> Self {
        Self::new(kind)
    }
    fn begin_part(&mut self, visible: bool) {
        self.reset(visible);
    }
    pub(crate) fn exceeded(
        &self,
        chars: usize,
        cell_chars: u64,
        area: u64,
    ) -> Option<&'static str> {
        if self.chars > chars {
            Some("text")
        } else if self.shown.saturating_mul(cell_chars) > chars as u64 {
            Some("cells")
        } else if self.cells() > area {
            Some("area")
        } else {
            None
        }
    }
    fn on_start(&mut self, name: &str, attrs: Attributes) -> Option<bool> {
        self.start(name, &attrs)
    }
    fn on_text(&mut self, data: &str) {
        self.text(data);
    }
    fn on_end(&mut self, name: &str) {
        self.end(name);
    }
    #[getter]
    fn hidden(&self) -> usize {
        self.hidden
    }
    #[getter]
    fn uncached(&self) -> usize {
        self.uncached
    }
    #[getter]
    fn formatted_columns(&self) -> Vec<u64> {
        self.columns.iter().copied().collect()
    }
    #[setter]
    fn set_formatted_styles(&mut self, styles: HashSet<String>) {
        self.styles = styles;
    }
    #[getter]
    fn chars(&self) -> usize {
        self.chars
    }
    #[getter]
    fn shown(&self) -> u64 {
        self.shown
    }
    #[getter]
    fn area(&self) -> u64 {
        self.cells()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_ranges_are_bounded_without_allocating_cells() {
        let mut scan = OfficeScan::new("xlsx".into());
        scan.reset(true);
        scan.start("worksheet", &Attributes::new()).unwrap();
        scan.start(
            "mergeCell",
            &Attributes::from([("ref".into(), "$B$2:XFD1048576".into())]),
        )
        .unwrap();
        assert_eq!(scan.cells(), 1_048_575 * 16_383);
        assert!(point("A$1bad", true).is_none());
        assert!(point(&"X".repeat(90), true).is_none());
    }
}
