//! Delimited text and visible spreadsheet cells. Never allocate a grid
//! from worksheet coordinates before enforcing the output limit.
use crate::documents::markdown;
use std::collections::{BTreeSet, HashMap, HashSet};

fn csv_rows(text: &str, delimiter: char, limit: usize) -> Option<Vec<Vec<String>>> {
    let mut chars = text.chars().peekable();
    let mut rows: Vec<Vec<String>> = vec![];
    while let Some(&next) = chars.peek() {
        if matches!(next, '\r' | '\n') {
            chars.next();
            continue;
        }
        let mut row = vec![];
        loop {
            let quoted = chars.next_if_eq(&'"').is_some();
            let mut field = String::new();
            let mut len = 0;
            loop {
                let ch = if quoted {
                    let c = chars.next()?;
                    if c == '"' && chars.next_if_eq(&'"').is_none() {
                        break;
                    }
                    c
                } else {
                    let Some(&c) = chars.peek() else { break };
                    if c == delimiter || matches!(c, '\r' | '\n') {
                        break;
                    }
                    chars.next();
                    c
                };
                len += 1;
                if len > limit {
                    return None;
                }
                field.push(ch);
            }
            row.push(field);
            match chars.next() {
                Some(c) if c == delimiter => {}
                None | Some('\r' | '\n') => break,
                _ => return None,
            }
        }
        if row.len() < 2 || rows.first().is_some_and(|first| first.len() != row.len()) {
            return None;
        }
        rows.push(row);
    }
    (rows.len() >= 2).then_some(rows)
}

pub fn csv(text: &str, limit: usize) -> Option<String> {
    [';', ',', '\t']
        .into_iter()
        .find_map(|delim| csv_rows(text, delim, limit))
        .map(|rows| markdown(&rows))
}

#[derive(Default)]
pub struct Sheet {
    cells: HashMap<(u64, u64), String>,
    rows: BTreeSet<u64>,
    columns: BTreeSet<u64>,
    hidden: HashSet<u64>,
    omitted_rows: HashSet<u64>,
    omitted_columns: HashSet<u64>,
    length: usize,
}

impl Sheet {
    pub fn hide(&mut self, start: i64, stop: i64) {
        self.hidden
            .extend((start.max(1)..=stop.min(16384)).map(|n| n as u64));
    }

    pub fn visible(&mut self, row: u64, column: u64, skip: bool) -> bool {
        if skip {
            self.omitted_rows.insert(row);
        }
        if self.hidden.contains(&column) {
            self.omitted_columns.insert(column);
            return false;
        }
        !skip
    }

    pub fn add(&mut self, row: u64, column: u64, value: String, limit: usize) -> bool {
        self.length = self.length.saturating_add(value.chars().count());
        self.rows.insert(row);
        self.columns.insert(column);
        let overhead = self
            .rows
            .len()
            .saturating_mul(self.columns.len())
            .saturating_mul(3);
        if self.length.saturating_add(overhead) > limit {
            return false;
        }
        self.cells.insert((row, column), value);
        true
    }

    pub fn finish(mut self, title: &str) -> (String, usize, usize) {
        let section = if self.cells.is_empty() {
            String::new()
        } else {
            let rows = self
                .rows
                .into_iter()
                .map(|r| {
                    self.columns
                        .iter()
                        .map(|&c| self.cells.remove(&(r, c)).unwrap_or_default())
                        .collect()
                })
                .collect::<Vec<_>>();
            format!("## {title}\n\n{}", markdown(&rows))
        };
        (section, self.omitted_rows.len(), self.omitted_columns.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn csv_preserves_quoted_lines_and_rejects_ragged_input() {
        assert_eq!(
            csv("a;b\r\n\"x\r\ny\";\"z\"\"!\"\n", 4).unwrap(),
            "| a | b |\n| --- | --- |\n| x<br>y | z\"! |"
        );
        assert_eq!(csv("a;b\nlong;2", 3), None);
        assert_eq!(csv("a;b\n\"x\"!;2", 8), None);
        assert_eq!(csv("a;b\nc", 1), None);
    }
    #[test]
    fn hidden_cells_and_sparse_grid_cannot_inflate_output() {
        let mut sheet = Sheet::default();
        sheet.hide(3, 5);
        assert!(!sheet.visible(1, 3, true));
        assert!(sheet.add(2, 1, "😀".into(), 4));
        assert!(!sheet.add(1000000, 16384, "2".into(), 13));
    }
}
