//! QA-2, QA-3 and QA-6. Group only within one example, keep first-mention
//! order for the per-document bit strings and never store the input text.
use crate::review::{self, Detection, Range};
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

type Evidence = (String, bool, String);
type Classes = HashMap<Evidence, Vec<usize>>;
type Outcomes = IndexMap<String, IndexMap<String, String>>;
type Counts = IndexMap<String, [usize; 2]>;

#[derive(Default)]
struct Entity {
    kind: String,
    mentions: usize,
    covered: usize,
    dictionary: bool,
    classes: BTreeSet<usize>,
}

#[derive(Default)]
struct Report {
    gold: IndexMap<String, [usize; 4]>,
    found: IndexMap<String, [usize; 3]>,
    classes: Counts,
    scenarios: IndexMap<Option<String>, Counts>,
    sources: HashSet<String>,
    outcomes: Outcomes,
    masked: usize,
    outside: usize,
    free: i64,
    candidates: usize,
    overmasked: usize,
}

struct Rules {
    titles: Vec<String>,
    classes: Classes,
    excluded: HashSet<usize>,
}

impl Rules {
    fn record(&self, entity: &mut Entity, kind: &str, origin: &str, context: &str, covered: bool) {
        if entity.mentions == 0 {
            entity.kind = kind.to_owned();
        }
        entity.mentions += 1;
        entity.covered += usize::from(covered);
        let dictionary = origin == "dictionary";
        entity.dictionary |= dictionary;
        let context = match context {
            "free" | "format_key" => context,
            _ => "",
        };
        if let Some(classes) = self
            .classes
            .get(&(kind.to_owned(), dictionary, context.to_owned()))
        {
            entity.classes.extend(classes);
        }
    }

    fn titles<'a>(&'a self, entity: &'a Entity) -> impl Iterator<Item = &'a String> {
        entity
            .classes
            .iter()
            .filter(|i| !entity.dictionary || !self.excluded.contains(i))
            .map(|&i| &self.titles[i])
    }
}

type Gold = (usize, usize, String, String, String, String);
struct Example {
    length: usize,
    predicted: Vec<Detection>,
    annotated: Vec<Gold>,
    candidates: Vec<Range>,
    source: String,
    scenario: Option<String>,
    identifier: Option<String>,
}

impl Report {
    fn add(&mut self, rules: &Rules, example: Example, observe: bool) -> Vec<(Vec<String>, bool)> {
        let Example {
            length,
            predicted,
            annotated,
            candidates,
            source,
            scenario,
            identifier,
        } = example;
        let gold = annotated
            .iter()
            .map(|(a, b, t, ..)| (*a, *b, t.clone()))
            .collect::<Vec<_>>();
        let (closed, matched, masked, outside, marked, candidates, overmasked) =
            review::score(&predicted, &gold, &candidates);
        if !source.is_empty() {
            self.sources.insert(source);
        }
        let mut groups = IndexMap::<String, Entity>::new();
        for ((_, _, kind, id, origin, context), covered) in annotated.into_iter().zip(closed) {
            rules.record(
                groups.entry(id).or_default(),
                &kind,
                &origin,
                &context,
                covered,
            );
        }
        let mut observations = vec![];
        for entity in groups.into_values() {
            let hidden = entity.covered == entity.mentions;
            let [total, protected, mentions, closed] =
                self.gold.entry(entity.kind.clone()).or_default();
            *total += 1;
            *protected += usize::from(hidden);
            *mentions += entity.mentions;
            *closed += entity.covered;
            let mut observed = vec![];
            for title in rules.titles(&entity) {
                if let Some(id) = &identifier {
                    self.outcomes
                        .entry(title.clone())
                        .or_default()
                        .entry(id.clone())
                        .or_default()
                        .push(if hidden { '1' } else { '0' });
                }
                let scenario_counts = self.scenarios.entry(scenario.clone()).or_default();
                for counts in [&mut self.classes, scenario_counts] {
                    let [yes, all] = counts.entry(title.clone()).or_default();
                    *yes += usize::from(hidden);
                    *all += 1;
                }
                if observe {
                    observed.push(title.clone());
                }
            }
            if observe {
                observations.push((observed, hidden));
            }
        }
        for ((_, _, kind), (correct, typed)) in predicted.into_iter().zip(matched) {
            let [all, right, same] = self.found.entry(kind).or_default();
            *all += 1;
            *right += usize::from(correct);
            *same += usize::from(typed);
        }
        self.masked += masked;
        self.outside += outside;
        self.free += length as i64 - marked as i64;
        self.candidates += candidates;
        self.overmasked += overmasked;
        observations
    }
}

pub fn compare_outcomes(
    before: &HashMap<String, String>,
    now: &HashMap<String, String>,
) -> Option<(usize, usize)> {
    if before.len() != now.len() {
        return None;
    }
    let (mut gained, mut lost) = (0, 0);
    for (key, actual) in now {
        let previous = before.get(key)?;
        if previous.len() != actual.len() {
            return None;
        }
        for (old, new) in previous.bytes().zip(actual.bytes()) {
            gained += usize::from(old < new);
            lost += usize::from(old > new);
        }
    }
    Some((gained, lost))
}

type Composition = HashMap<String, Vec<String>>;
type Change = (String, String, usize, usize, usize);

pub fn composition(before: &Composition, after: &Composition) -> Option<Vec<Change>> {
    let mut groups = BTreeMap::<(&str, &str), [usize; 3]>::new();
    for (key, old) in before {
        let group = (old.first()?.as_str(), old.get(1)?.as_str());
        match after.get(key) {
            Some(new) if old == new => {}
            Some(new) if old.get(..2) == new.get(..2) => groups.entry(group).or_default()[2] += 1,
            _ => groups.entry(group).or_default()[1] += 1,
        }
    }
    for (key, new) in after {
        if before
            .get(key)
            .is_none_or(|old| old.get(..2) != new.get(..2))
        {
            groups.entry((new.first()?, new.get(1)?)).or_default()[0] += 1;
        }
    }
    Some(
        groups
            .into_iter()
            .map(|((purpose, scenario), [add, remove, edit])| {
                (purpose.to_owned(), scenario.to_owned(), add, remove, edit)
            })
            .collect(),
    )
}

#[cfg(feature = "python")]
pub use python::register;

#[cfg(feature = "python")]
mod python {
    use super::*;

    use pyo3::{
        exceptions::PyValueError,
        prelude::*,
        types::{PyDict, PyTuple},
    };
    type Obj<'py> = Bound<'py, PyAny>;
    type RuleTable = (Vec<String>, Classes, HashSet<usize>);

    fn parse_rules((titles, classes, excluded): RuleTable) -> PyResult<Rules> {
        if classes.values().flatten().any(|&i| i >= titles.len()) {
            return Err(PyValueError::new_err("invalid quality class"));
        }
        Ok(Rules {
            titles,
            classes,
            excluded,
        })
    }

    #[pyfunction]
    fn evaluate<'py>(
        examples: &Obj<'py>,
        table: RuleTable,
        report: &Obj<'py>,
        kind: &Obj<'py>,
        observe: Option<&Obj<'py>>,
    ) -> PyResult<()> {
        let py = report.py();
        let rules = parse_rules(table)?;
        let mut scores = Report::default();
        for example in examples.try_iter()? {
            let (length, predicted, annotated, candidates, source, scenario, identifier) =
                example?.extract()?;
            let row = Example {
                length,
                predicted,
                annotated,
                candidates,
                source,
                scenario,
                identifier,
            };
            let watching = observe.is_some();
            let observations = py.detach(|| scores.add(&rules, row, watching));
            if let Some(observe) = observe {
                for (classes, hidden) in observations {
                    observe.call1((PyTuple::new(py, classes)?, hidden))?;
                }
            }
        }
        for (name, counts) in scores.gold {
            let ty = kind.call1((name,))?;
            for (field, n) in ["entities", "protected", "mentions", "mentions_hidden"]
                .into_iter()
                .zip(counts)
            {
                report.getattr(field)?.set_item(&ty, n)?;
            }
        }
        for (name, counts) in scores.found {
            let ty = kind.call1((name,))?;
            for (field, n) in ["found", "correct", "typed"].into_iter().zip(counts) {
                report.getattr(field)?.set_item(&ty, n)?;
            }
        }
        report.setattr("classes", scores.classes)?;
        report.setattr("scenarios", scores.scenarios)?;
        report.setattr("sources", scores.sources)?;
        report.setattr("outcomes", scores.outcomes)?;
        report.setattr("chars_masked", scores.masked)?;
        report.setattr("chars_outside", scores.outside)?;
        report.setattr("chars_free", scores.free)?;
        report.setattr("candidates", scores.candidates)?;
        report.setattr("overmasked", scores.overmasked)?;
        Ok(())
    }

    type Matrix = (Vec<Vec<usize>>, Vec<usize>, usize);
    #[pyfunction]
    fn coverage_matrix(
        rows: &Obj<'_>,
        table: RuleTable,
        scenarios: Vec<String>,
        checks: Vec<String>,
    ) -> PyResult<Matrix> {
        let rules = parse_rules(table)?;
        let mut cells = vec![vec![0; scenarios.len() + 1]; rules.titles.len()];
        let mut checked = vec![0; checks.len()];
        let mut repeated = 0;
        for row in rows.try_iter()? {
            let row = row?;
            let meta = row.getattr("metadata")?;
            let scenario = meta.call_method1("get", ("scenario",))?;
            let scenario = scenario.extract::<&str>().unwrap_or_default();
            let col = scenarios
                .iter()
                .position(|s| s == scenario)
                .unwrap_or(scenarios.len());
            if let Some(done) = meta.cast::<PyDict>()?.get_item("checks")? {
                for (n, key) in checks.iter().enumerate() {
                    checked[n] += usize::from(done.contains(key)?);
                }
            }
            let mut entities = HashMap::<String, Entity>::new();
            for span in row.getattr("spans")?.try_iter()? {
                let span = span?;
                let id = span.get_item("entity")?.repr()?.extract::<String>()?;
                let origin = span.call_method1("get", ("origin",))?;
                let context = span.call_method1("get", ("secret_context",))?;
                let kind = span.get_item("type")?;
                let kind = kind.extract::<&str>()?;
                if !rules
                    .classes
                    .contains_key(&(kind.to_owned(), false, String::new()))
                {
                    return Err(PyValueError::new_err("invalid entity type"));
                }
                rules.record(
                    entities.entry(id).or_default(),
                    kind,
                    origin.extract::<&str>().unwrap_or_default(),
                    context.extract::<&str>().unwrap_or_default(),
                    false,
                );
            }
            let mut present = HashSet::new();
            for entity in entities.into_values() {
                repeated += usize::from(entity.mentions > 1);
                for i in entity.classes {
                    if !entity.dictionary || !rules.excluded.contains(&i) {
                        present.insert(i);
                    }
                }
            }
            for i in present {
                cells[i][col] += 1;
            }
        }
        Ok((cells, checked, repeated))
    }

    #[pyfunction]
    fn composition_changes(previous: Composition, current: Composition) -> PyResult<Vec<Change>> {
        composition(&previous, &current).ok_or_else(|| PyValueError::new_err("invalid composition"))
    }

    #[pyfunction]
    fn outcome_changes(
        before: HashMap<String, String>,
        now: HashMap<String, String>,
    ) -> Option<(usize, usize)> {
        compare_outcomes(&before, &now)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(evaluate, m)?)?;
        m.add_function(wrap_pyfunction!(coverage_matrix, m)?)?;
        m.add_function(wrap_pyfunction!(composition_changes, m)?)?;
        m.add_function(wrap_pyfunction!(outcome_changes, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassignment_counts_as_removal_and_addition() {
        let rows = |scenario: &str| {
            HashMap::from([(
                "one".into(),
                vec!["control".into(), scenario.into(), "id".into()],
            )])
        };
        let result = composition(&rows("log"), &rows("config")).unwrap();
        assert_eq!(result[0].2, 1);
        assert_eq!(result[1].3, 1);
    }

    #[test]
    fn gains_never_cancel_losses_and_unaligned_results_are_incomparable() {
        let cases = |s: &str| HashMap::from([("one".into(), s.to_owned())]);
        assert_eq!(compare_outcomes(&cases("01"), &cases("10")), Some((1, 1)));
        assert_eq!(compare_outcomes(&cases("01"), &cases("1")), None);
    }
    #[test]
    fn one_uncovered_mention_keeps_the_entity_open() {
        let mut report = Report::default();
        let rules = Rules {
            classes: HashMap::from([
                (("HOST".into(), false, "".into()), vec![0]),
                (("HOST".into(), true, "".into()), vec![1]),
            ]),
            titles: vec!["hosts".into(), "dictionary".into()],
            excluded: HashSet::from([0]),
        };
        let row = Example {
            length: 5,
            predicted: vec![(0, 1, "HOST".into())],
            annotated: vec![
                (0, 1, "HOST".into(), "1".into(), "".into(), "".into()),
                (
                    2,
                    3,
                    "HOST".into(),
                    "1".into(),
                    "dictionary".into(),
                    "".into(),
                ),
            ],
            candidates: vec![],
            source: "d".into(),
            scenario: Some("log".into()),
            identifier: Some("example".into()),
        };
        report.add(&rules, row, false);
        assert_eq!(report.gold["HOST"], [1, 0, 2, 1]);
        assert_eq!(report.outcomes["dictionary"]["example"], "0");
        assert!(!report.classes.contains_key("hosts"));
    }
}
