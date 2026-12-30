//! Independent final check of the actual outgoing text. An allowed short
//! substring must not grant an exception for a longer sensitive value.
use crate::{
    address,
    matching::{Bounds, Digits, Forms},
    surrogates::Table,
    text::Offsets,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

pub type Owner = Option<String>;
pub type Leak = (usize, usize, Owner);

pub struct Index {
    opened: Forms,
    values: Forms,
    owners: Vec<Owner>,
    ips: HashMap<String, Owner>,
    digits: Digits,
    numbers: Vec<Owner>,
}

impl Index {
    // Inputs are filtered by active policies at snapshot creation. Entities
    // precede dictionary entries so an exact tie is attributed to the chat.
    pub fn new(
        open: Vec<String>,
        values: Vec<(String, Bounds, Owner)>,
        ips: HashMap<String, Owner>,
        numbers: HashMap<String, Owner>,
    ) -> Result<Self, aho_corasick::BuildError> {
        let opened = Forms::new(open.iter().map(|s| (s.as_str(), Bounds::Letters)))?;
        let forms = Forms::new(values.iter().map(|(s, m, _)| (s.as_str(), *m)))?;
        let owners = values.into_iter().map(|v| v.2).collect();
        let (keys, numbers) = numbers.into_iter().unzip();
        Ok(Self {
            opened,
            values: forms,
            owners,
            ips,
            digits: Digits::new(keys),
            numbers,
        })
    }

    pub fn check(&self, text: &str, table: &Table) -> Vec<Leak> {
        let fakes = table.find(text, true);
        let remaining = if fakes.is_empty() {
            Cow::Borrowed(text)
        } else {
            let mut chars: Vec<_> = text.chars().collect();
            for (a, b, _) in fakes {
                chars[a..b].fill(' ');
            }
            Cow::Owned(chars.into_iter().collect::<String>())
        };
        let mut allowed = self.opened.find(&remaining);
        allowed.sort_unstable();
        let mut reach = 0;
        allowed.retain(|&(_, end, _)| {
            if end <= reach {
                false
            } else {
                reach = end;
                true
            }
        });
        let outside = |start, end| {
            let i = allowed.partition_point(|&(a, _, _)| a <= start);
            i == 0 || allowed[i - 1].1 < end
        };
        let mut hits = BTreeMap::new();
        for (start, end, payload) in self.values.find(&remaining) {
            if outside(start, end) {
                hits.entry((start, end))
                    .or_insert_with(|| self.owners[payload].clone());
            }
        }
        if !self.ips.is_empty() {
            let offsets = Offsets::new(&remaining);
            let mut max_end = 0;
            let spans: Vec<_> = hits
                .keys()
                .map(|&(a, b)| {
                    max_end = max_end.max(b);
                    (a, max_end)
                })
                .collect();
            address::addresses(&remaining, true, true, true, |ip| {
                let Some(owner) = self.ips.get(&ip.key).or_else(|| self.ips.get(&ip.bare)) else {
                    return;
                };
                if table.addresses.contains(&ip.bare) || table.addresses.contains(&ip.key) {
                    return;
                }
                let (a, b) = (offsets.character(ip.start), offsets.character(ip.end));
                let at = spans.partition_point(|&(s, _)| s < b);
                if (at == 0 || spans[at - 1].1 <= a) && outside(a, b) {
                    hits.entry((a, b)).or_insert_with(|| owner.clone());
                }
            });
        }
        for (a, b, i) in self.digits.find(&remaining) {
            if outside(a, b) {
                hits.entry((a, b))
                    .or_insert_with(|| self.numbers[i].clone());
            }
        }
        hits.into_iter()
            .map(|((a, b), owner)| (a, b, owner))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_exceptions_and_encoded_originals() {
        let idx = Index::new(
            vec!["user".into()],
            vec![
                ("user".into(), Bounds::Letters, None),
                ("user@demo.test".into(), Bounds::Letters, Some("a".into())),
                ("user@demo.test".into(), Bounds::Letters, None),
            ],
            HashMap::from([("10.1.2.3".into(), None)]),
            HashMap::new(),
        )
        .unwrap();
        let table = Table::new(vec![("user".into(), "host".into(), true)]);
        assert!(idx.check("user", &table).is_empty());
        assert_eq!(
            idx.check("user USER%40demo.test 010.001.002.003", &Table::default()),
            [(5, 21, Some("a".into())), (22, 37, None)]
        );
    }
}
