//! Move complete restoration marks through edits using the same stable
//! longest-block ordering as SequenceMatcher. The changed middle is bounded
//! independently from the sizes of the unchanged prefix and suffix.
use crate::restore::Piece;
use std::collections::HashMap;

type Block = (usize, usize, usize);

fn middle(before: &[char], after: &[char]) -> Vec<Block> {
    let mut index: HashMap<char, Vec<usize>> = HashMap::new();
    for (j, &c) in after.iter().enumerate() {
        index.entry(c).or_default().push(j);
    }
    // Frequent symbols cannot anchor a block. They can extend one on
    // either side, including an otherwise empty match at the start.
    if after.len() >= 200 {
        index.retain(|_, positions| positions.len() <= after.len() / 100 + 1);
    }
    let mut todo = vec![(0, before.len(), 0, after.len())];
    let mut raw = vec![];
    let mut lengths = vec![(0, 0); after.len()];
    while let Some((a0, a1, b0, b1)) = todo.pop() {
        let (mut a, mut b, mut size) = (a0, b0, 0);
        lengths[b0..b1].fill((0, 0));
        for (i, c) in before.iter().enumerate().take(a1).skip(a0) {
            let Some(positions) = index.get(c) else {
                continue;
            };
            // Descending positions leave the previous row intact at j-1.
            for &j in positions.iter().rev() {
                if j < b0 {
                    break;
                }
                if j >= b1 {
                    continue;
                }
                let length = if j > b0 && lengths[j - 1].0 == i {
                    lengths[j - 1].1 + 1
                } else {
                    1
                };
                lengths[j] = (i + 1, length);
                if length > size || length == size && i + 1 == a + size && j + 1 < b + size {
                    (a, b, size) = (i + 1 - length, j + 1 - length, length);
                }
            }
        }
        while a > a0 && b > b0 && before[a - 1] == after[b - 1] {
            a -= 1;
            b -= 1;
            size += 1;
        }
        while a + size < a1 && b + size < b1 && before[a + size] == after[b + size] {
            size += 1;
        }
        if size == 0 {
            continue;
        }
        raw.push((a, b, size));
        if a > a0 && b > b0 {
            todo.push((a0, a, b0, b));
        }
        if a + size < a1 && b + size < b1 {
            todo.push((a + size, a1, b + size, b1));
        }
    }
    raw.sort_unstable();
    let mut blocks: Vec<Block> = vec![];
    for (a, b, size) in raw {
        if let Some((left, right, len)) = blocks.last_mut()
            && *left + *len == a
            && *right + *len == b
        {
            *len += size;
        } else {
            blocks.push((a, b, size));
        }
    }
    blocks
}

pub fn retained(before: &str, after: &str, marks: &[(usize, usize)]) -> Vec<Block> {
    let len = before.chars().count();
    let next = after.chars().count();
    let prefix = before
        .chars()
        .zip(after.chars())
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = before
        .chars()
        .rev()
        .zip(after.chars().rev())
        .take(len.min(next) - prefix)
        .take_while(|(a, b)| a == b)
        .count();
    let mut blocks = vec![(0, 0, prefix)];
    if len.max(next) - suffix - prefix <= 4096 {
        let lhs = before
            .chars()
            .skip(prefix)
            .take(len - prefix - suffix)
            .collect::<Vec<_>>();
        let rhs = after
            .chars()
            .skip(prefix)
            .take(next - prefix - suffix)
            .collect::<Vec<_>>();
        blocks.extend(
            middle(&lhs, &rhs)
                .into_iter()
                .map(|(a, b, n)| (a + prefix, b + prefix, n)),
        );
    }
    blocks.push((len - suffix, next - suffix, suffix));
    let mut moved = vec![];
    let mut i = 0;
    for (left, right, size) in blocks {
        while i < marks.len() && marks[i].0 < left + size {
            let (start, end) = marks[i];
            if start >= left && end >= start && end <= left + size {
                moved.push((i, right + (start - left), right + (end - left)));
            }
            i += 1;
        }
    }
    moved
}

pub type Mark = (usize, usize, usize, usize, String);

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn restore_marks(pieces: Vec<Piece>, raw_marks: bool) -> (String, Vec<Mark>) {
    let mut result = String::new();
    let mut marks = Vec::new();
    let (mut pos, mut source) = (0, 0);
    for (text, kind, raw) in pieces {
        let end = pos + text.chars().count();
        let raw_end = if raw_marks {
            source + raw.chars().count()
        } else {
            0
        };
        if let Some(kind) = kind {
            marks.push((pos, end, source, raw_end, kind));
        }
        result.push_str(&text);
        pos = end;
        source = raw_end;
    }
    (result, marks)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unchanged_middle_and_suffix() {
        let marks = retained(
            "x адр 🌿 end",
            "12 адр 99 end",
            &[(0, 1), (2, 5), (6, 7), (8, 11)],
        );
        assert_eq!(marks, [(1, 3, 6), (3, 10, 13)]);
        let repeated = "а".repeat(250);
        assert!(
            retained(
                &format!("x{repeated}b"),
                &format!("y{repeated}z"),
                &[(1, 2)]
            )
            .is_empty()
        );
    }
}
