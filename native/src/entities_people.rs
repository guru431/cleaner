//! Name resolution works on analyses, not a particular morphological model.
//! Preserve the order of analyses and parts when enriching a person.
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

pub type Parts = Vec<(String, String)>;
pub type Word = (Parts, String, bool);
pub type Mention = Vec<Word>;

const GIVEN: [&str; 2] = ["first", "middle"];

pub fn tokens(text: &str) -> Vec<&str> {
    static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
        let c = r"[[\p{L}\p{N}]--\d]";
        Regex::new(&format!(r"{c}\.|{c}+(?:-{c}+)*")).unwrap()
    });
    TOKENS.find_iter(text).map(|m| m.as_str()).collect()
}

pub fn rank(mention: &[Word]) -> usize {
    let mut full = 0;
    let mut nominative = true;
    for (_, initial, nom) in mention {
        if initial.is_empty() {
            full += 1;
            nominative &= nom;
        }
    }
    usize::from(nominative && full > 0) * 1000 + 9 * full + mention.len()
}

#[derive(Default)]
pub struct Person {
    pub parts: Parts,
    pub words: Vec<String>,
}

#[derive(PartialEq)]
enum Outcome {
    Match,
    New,
    Conflict,
}

fn initials(mention: &[Word]) -> impl Iterator<Item = (&'static str, &str)> {
    let missing = GIVEN.into_iter().filter(|role| {
        !mention
            .iter()
            .any(|(options, _, _)| options.first().is_some_and(|(r, _)| r == role))
    });
    missing.zip(
        mention
            .iter()
            .filter(|(_, initial, _)| !initial.is_empty())
            .map(|(_, i, _)| i.as_str()),
    )
}

impl Person {
    fn part(&self, role: &str) -> Option<&str> {
        self.parts
            .iter()
            .find(|(r, _)| r == role)
            .map(|(_, v)| v.as_str())
    }

    fn initial(&self, role: &str) -> Option<char> {
        self.part(role)?.chars().next()
    }

    fn missing(&self, role: &str) -> bool {
        role != "word" && self.part(role).is_none()
    }

    fn outcome(&self, options: &Parts) -> Outcome {
        if options.iter().any(|(role, value)| {
            self.words.contains(value)
                || self
                    .parts
                    .iter()
                    .any(|(r, v)| (role == "word" || role == r) && value == v)
        }) {
            Outcome::Match
        } else if options.iter().any(|(r, _)| self.missing(r)) {
            Outcome::New
        } else {
            Outcome::Conflict
        }
    }

    pub fn add(&mut self, mention: &[Word]) {
        for (options, initial, _) in mention {
            if !initial.is_empty() || options.is_empty() || self.outcome(options) == Outcome::Match
            {
                continue;
            }
            if let Some(part) = options.iter().find(|(role, _)| self.missing(role)) {
                self.parts.push(part.clone());
            } else if !self.words.contains(&options[0].1) {
                self.words.push(options[0].1.clone());
            }
        }
    }

    pub fn compatible(&self, mention: &[Word], earlier: &[Mention]) -> bool {
        let mut matched = false;
        let avoid_surname = !self.words.is_empty()
            && self.part("first").is_some()
            && self.missing("last")
            && mention
                .iter()
                .filter(|(_, initial, _)| initial.is_empty())
                .count()
                >= 2;
        for (options, initial, _) in mention {
            if !initial.is_empty() {
                continue;
            }
            match self.outcome(options) {
                Outcome::Conflict => return false,
                Outcome::Match => matched = true,
                Outcome::New if avoid_surname && options.iter().any(|(r, _)| r == "last") => {
                    return false;
                }
                Outcome::New => (),
            }
        }
        let mut stored: HashMap<_, HashSet<char>> = HashMap::new();
        for form in earlier {
            for (role, i) in initials(form) {
                if let Some(c) = i.chars().next() {
                    stored.entry(role).or_default().insert(c);
                }
            }
        }
        for (role, i) in initials(mention) {
            let Some(c) = i.chars().next() else {
                return false;
            };
            let known = self.initial(role);
            if known.is_some_and(|k| k != c) || stored.get(role).is_some_and(|s| !s.contains(&c)) {
                return false;
            }
            matched |= known.is_some() || stored.contains_key(role);
        }
        for (options, _, _) in mention {
            let Some((role, _)) = options.first() else {
                continue;
            };
            if let Some(set) = stored.get(role.as_str())
                && self.initial(role).is_none()
                && !options
                    .iter()
                    .any(|(r, v)| r == role && v.chars().next().is_some_and(|c| set.contains(&c)))
            {
                return false;
            }
        }
        matched
    }

    pub fn keys(&self) -> HashSet<String> {
        if self.parts.is_empty() && self.words.is_empty() {
            return HashSet::from([String::new()]);
        }
        let mut keys: HashSet<_> = self
            .parts
            .iter()
            .map(|(_, v)| v)
            .chain(&self.words)
            .map(|v| format!("={v}"))
            .collect();
        for role in ["last", "first", "middle"] {
            if self.missing(role) {
                keys.insert(format!("-{role}"));
            }
        }
        let mut initials = 0;
        for role in GIVEN {
            if let Some(c) = self.initial(role) {
                keys.insert(format!(".{c}"));
                initials += 1;
            }
        }
        if initials == 0 {
            keys.insert("-.".into());
        }
        keys
    }
}

pub fn word_keys((options, initial, _): &Word) -> HashSet<String> {
    let mut keys = HashSet::from([String::new()]);
    if !initial.is_empty() {
        keys.extend([format!(".{initial}"), "-first".into(), "-middle".into()]);
    } else {
        for (role, value) in options {
            keys.insert(format!("={value}"));
            if role != "word" {
                keys.insert(format!("-{role}"));
            }
        }
    }
    keys
}

/// Search by the rarest word. Old missing-role keys may stay after adding a
/// part; the compatibility check is always run on the current form.
#[derive(Default)]
pub struct NameIndex(HashMap<String, HashSet<usize>>);

impl NameIndex {
    pub fn insert(&mut self, index: usize, person: &Person) {
        for key in person.keys() {
            self.0.entry(key).or_default().insert(index);
        }
    }

    pub fn candidates(&self, mention: &[Word]) -> BTreeSet<usize> {
        let keys = mention.iter().map(word_keys).min_by_key(|keys| {
            keys.iter()
                .filter_map(|k| self.0.get(k))
                .map(HashSet::len)
                .sum::<usize>()
        });
        keys.into_iter()
            .flatten()
            .filter_map(|k| self.0.get(&k))
            .flatten()
            .copied()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn full(role: &str, name: &str) -> Word {
        (vec![(role.into(), name.into())], String::new(), true)
    }
    #[test]
    fn initials_and_index() {
        assert_eq!(
            tokens("И. П. Иванов-Петров 42"),
            ["И.", "П.", "Иванов-Петров"]
        );
        let full_name = vec![full("last", "иванов"), full("first", "иван")];
        let short = vec![(Vec::new(), "и".into(), true), full("last", "иванов")];
        let mut person = Person::default();
        person.add(&short);
        let mut names = NameIndex::default();
        names.insert(8, &person);
        assert!(names.candidates(&full_name).contains(&8));
        assert!(person.compatible(&full_name, std::slice::from_ref(&short)));
        assert!(!person.compatible(
            &[full("first", "петр"), full("last", "иванов")],
            std::slice::from_ref(&short)
        ));
        assert!(rank(&full_name) > rank(&short));
    }
}
