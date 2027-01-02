//! QA-3 classes are shared by evaluation, coverage and the dashboard.
//! A dictionary hit can belong to a second class such as PERSON. For hosts
//! and terms it is excluded even if only one mention came from the dictionary.
#[derive(Clone, Copy)]
enum Match {
    Types(&'static [&'static str]),
    Secret(&'static str),
    Dictionary,
    OutsideDictionary(&'static [&'static str]),
}

impl Match {
    fn accepts(self, kind: &str, dictionary: bool, context: &str) -> bool {
        match self {
            Self::Types(types) => types.contains(&kind),
            Self::Secret(class) => {
                kind == "SECRET"
                    && match context {
                        "free" | "format_key" => class == context,
                        _ => class.is_empty(),
                    }
            }
            Self::Dictionary => dictionary,
            Self::OutsideDictionary(types) => !dictionary && types.contains(&kind),
        }
    }
}

use Match::*;
const GROUPS: &[(&str, Match, Option<f64>)] = &[
    (
        "Жёсткий формат и контрольная сумма",
        Types(&["EMAIL", "IP", "MAC", "INN", "SNILS", "OGRN", "CARD"]),
        Some(0.99),
    ),
    ("Секреты: формат или ключ", Secret("format_key"), Some(0.99)),
    ("Секреты: свободный контекст", Secret("free"), None),
    ("Секреты: не классифицированы", Secret(""), None),
    ("Словарь организации", Dictionary, Some(1.0)),
    ("ФИО", Types(&["PERSON"]), Some(0.90)),
    (
        "Организации и почтовые адреса",
        Types(&["ORG", "ADDRESS"]),
        Some(0.80),
    ),
    (
        "Хосты и учётные записи",
        OutsideDictionary(&["HOST", "ACCOUNT"]),
        None,
    ),
    ("TERM", OutsideDictionary(&["TERM"]), None),
    ("PHONE", Types(&["PHONE"]), None),
    ("PASSPORT", Types(&["PASSPORT"]), None),
    ("BANK_ACCOUNT", Types(&["BANK_ACCOUNT"]), None),
    ("KPP", Types(&["KPP"]), None),
    ("OMS", Types(&["OMS"]), None),
    ("BIRTHDATE", Types(&["BIRTHDATE"]), None),
    ("DOMAIN", Types(&["DOMAIN"]), None),
    ("SID", Types(&["SID"]), None),
    ("DN", Types(&["DN"]), None),
];

// The same immutable classification is used for control coverage, the
// CLI and all layers. No Python dictionaries cross this boundary.
pub(super) static RULES: std::sync::LazyLock<super::Rules> = std::sync::LazyLock::new(|| {
    let titles = GROUPS
        .iter()
        .map(|(title, _, _)| title.to_string())
        .collect();
    let excluded = GROUPS
        .iter()
        .enumerate()
        .filter_map(|(i, (_, rule, _))| matches!(rule, OutsideDictionary(_)).then_some(i))
        .collect();
    let mut table = super::Classes::new();
    for kind in crate::restore::TYPES.split('|') {
        for dictionary in [false, true] {
            for context in ["", "free", "format_key"] {
                let classes = GROUPS
                    .iter()
                    .enumerate()
                    .filter_map(|(i, (_, rule, _))| {
                        rule.accepts(kind, dictionary, context).then_some(i)
                    })
                    .collect();
                table.insert((kind.to_owned(), dictionary, context.to_owned()), classes);
            }
        }
    }

    super::Rules {
        titles,
        classes: table,
        excluded,
    }
});

#[cfg(feature = "python")]
pub(super) fn targets() -> impl Iterator<Item = (&'static str, Option<f64>)> {
    GROUPS.iter().map(|(title, _, target)| (*title, *target))
}

#[cfg(feature = "python")]
pub(super) fn register(m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    use pyo3::prelude::*;

    #[pyclass(frozen, module = "_cleaner_core")]
    struct Predicate(Match);

    #[pymethods]
    impl Predicate {
        fn __call__(&self, kind: &str, origin: &str, context: &str) -> bool {
            self.0.accepts(kind, origin == "dictionary", context)
        }
    }

    #[pyfunction]
    fn eval_classes() -> Vec<(&'static str, Predicate, Option<f64>)> {
        GROUPS
            .iter()
            .map(|&(title, rule, goal)| (title, Predicate(rule), goal))
            .collect()
    }

    m.add_function(wrap_pyfunction!(eval_classes, m)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_dictionary_and_secret_classes() {
        assert_eq!(RULES.titles.len(), GROUPS.len());
        let targets = |kind, origin, ctx| {
            GROUPS
                .iter()
                .filter(|(_, rule, _)| rule.accepts(kind, origin, ctx))
                .map(|(title, _, target)| (*title, *target))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            targets("HOST", true, ""),
            [("Словарь организации", Some(1.0))]
        );
        assert_eq!(targets("PERSON", true, "").len(), 2);
        assert_eq!(
            targets("SECRET", false, "legacy"),
            [("Секреты: не классифицированы", None)]
        );
        assert_eq!(
            targets("SECRET", false, "format_key"),
            [("Секреты: формат или ключ", Some(0.99))]
        );
    }
}
