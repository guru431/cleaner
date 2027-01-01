//! Evidence cards and actions on the review screen. Each occurrence keeps
//! its own detector list and policy, even for a repeated replacement.
use super::{Dict, Obj};
use crate::{
    detectors::orgs,
    text::{space, word},
};
use indexmap::{IndexMap, IndexSet};
use pyo3::{
    prelude::*,
    types::{PyDict, PySlice},
};
use std::collections::{HashMap, HashSet};

fn advice<'py>(tr: &Obj<'py>, name: &str, blocked: bool, sources: &[&str]) -> PyResult<Obj<'py>> {
    if blocked {
        let kwargs = PyDict::new(tr.py());
        kwargs.set_item("type_name", name)?;
        return tr.call(("Тип «{type_name}» администратор велел блокировать: текст не выдаётся, пока фрагмент в нём. Ошибка распознавания — снимите замену; неверный тип — смените его в таблице замен; политику меняет администратор.",), Some(&kwargs));
    }
    let label = if sources.contains(&"manual") {
        "Скрыто решением пользователя в этом чате. Отменить — «Снять замену во всём чате»."
    } else if sources == ["dict"] {
        "Значение есть в словаре организации или шаблонах либо уже скрыто в этом чате. Не нужно скрывать — снимите замену; во всех чатах — администратор добавит его в «никогда не скрывать»."
    } else {
        "Ложное срабатывание — «Снять замену во всём чате»; неверный тип — «Сменить тип» в таблице замен; два написания одного значения — «Присоединить» там же."
    };
    tr.call1((label,))
}

type SourceLabels = IndexMap<String, (String, String)>;
type TypeLabels<'py> = HashMap<String, (String, Obj<'py>, String)>;

#[pyfunction]
pub(super) fn review_reasons<'py>(
    item: &Obj<'py>,
    entities: &Dict<'py>,
    types: TypeLabels<'py>,
    sources: SourceLabels,
    seniority: &str,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = item.py();
    let result = PyDict::new(py);
    let mut tips = HashMap::<(String, Vec<&str>), Obj<'py>>::new();
    for span in item.getattr("spans")?.try_iter()? {
        let span = span?.cast_into::<PyDict>()?;
        let Some(entity) = entities.get_item(span.as_any().get_item("entity_id")?)? else {
            continue;
        };
        let code: String = entity.getattr("type")?.extract()?;
        let (name, policy, policy_name) = types
            .get(&code)
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("Unknown type"))?;
        let key = format!(
            "{}:{}",
            span.as_any().get_item("start")?,
            span.as_any().get_item("end")?
        );
        let mut codes = vec![];
        let mut names = vec![];
        let mut short = IndexMap::<&str, Vec<&str>>::new();
        if let Some(found) = span.get_item("sources")? {
            for (id, (label, full)) in &sources {
                if found.contains(id)? {
                    codes.push(id.as_str());
                    names.push(full.as_str());
                    short.entry(label).or_default().push(full);
                }
            }
        }
        let mut held = vec![];
        if let Some(inner) = span.get_item("held")? {
            for t in inner.try_iter()? {
                let t = t?;
                let (name, rule, _) = types
                    .get(t.extract::<&str>()?)
                    .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("Unknown held type"))?;
                if rule.eq("block")? {
                    held.push(name.as_str());
                }
            }
        }
        let tip = if !held.is_empty() && !policy.eq("block")? {
            held.sort_unstable();
            let fields = PyDict::new(py);
            fields.set_item("types", held.join(tr.call1(("», «",))?.extract()?))?;
            tr.call(("Внутри фрагмента найдено значение типа «{types}», который администратор велел блокировать: текст не выдаётся, пока фрагмент в нём; политику меняет администратор.",),Some(&fields))?
        } else {
            let rule = (code.clone(), codes.clone());
            if let Some(tip) = tips.get(&rule) {
                tip.clone()
            } else {
                let tip = advice(tr, name, policy.eq("block")?, &codes)?;
                tips.insert(rule, tip.clone());
                tip
            }
        };
        let row = PyDict::new(py);
        row.set_item("surrogate", span.as_any().get_item("surrogate")?)?;
        row.set_item("type", name)?;
        row.set_item("code", code)?;
        row.set_item("sources", &codes)?;
        row.set_item("names", names)?;
        row.set_item(
            "validated",
            span.call_method1("get", ("validated",))?.is_truthy()?,
        )?;
        row.set_item(
            "short",
            short
                .into_iter()
                .map(|(label, names)| (label, names.join("; ")))
                .collect::<Vec<_>>(),
        )?;
        row.set_item("policy", policy_name)?;
        row.set_item("advice", tip)?;
        row.set_item("seniority", if codes.len() > 1 { seniority } else { "" })?;
        result.set_item(key, row)?;
    }
    Ok(result)
}

fn different_legal_forms<'a>(forms: impl IntoIterator<Item = &'a String>) -> bool {
    let mut values = forms
        .into_iter()
        .map(|v| orgs::legal_form(v))
        .filter(|v| !v.is_empty());
    let Some(first) = values.next() else {
        return false;
    };
    values.any(|v| v != first)
}

fn near_unit(s: &str) -> bool {
    let s = s.trim_start_matches(space).to_lowercase();
    ["₽", "€", "$", "руб", "долл", "евро", "м²", "тонн"]
        .iter()
        .any(|prefix| s.starts_with(prefix))
        || ["кг", "шт", "км"].iter().any(|unit| {
            s.strip_prefix(unit)
                .is_some_and(|tail| !tail.starts_with(word))
        })
}

type Labels = Vec<(String, String)>;
type Split = (String, String, String, usize);

#[pyfunction]
pub(super) fn review_suggestions(
    item: &Obj<'_>,
    state: &Obj<'_>,
    names: &Dict<'_>,
    labels: (&str, &str, &str),
) -> PyResult<(Labels, Vec<Split>, Labels)> {
    let (currency, mixed, secret) = labels;
    let py = item.py();
    let original = item.getattr("original")?;
    let slice = |a: usize, b: usize| {
        original
            .get_item(PySlice::new(py, a as isize, b as isize, 1))?
            .extract::<String>()
    };
    let entities = state.getattr("entities")?.cast_into::<PyDict>()?;
    let written = state.getattr("written")?.is_truthy()?;
    let mut groups = IndexMap::<String, IndexSet<String>>::new();
    let mut multiple = HashMap::new();
    let mut secrets = HashSet::new();
    let mut hints = vec![];
    let mut splits = vec![];
    for span in item.getattr("spans")?.try_iter()? {
        let span = span?;
        let id: String = span.get_item("entity_id")?.extract()?;
        let Some(entity) = entities.get_item(&id)? else {
            continue;
        };
        let kind = entity.getattr("type")?;
        let kind = kind.extract::<&str>()?;
        let a = span.get_item("start")?.extract::<usize>()?;
        let b = span.get_item("end")?.extract::<usize>()?;
        let label = span.get_item("surrogate")?;
        match kind {
            "PERSON" if !written => {
                splits.push((format!("{a}:{b}"), label.extract()?, slice(a, b)?, a + 1))
            }
            "ORG" => {
                let value = slice(a, b)?;
                if !written {
                    if !multiple.contains_key(&id) {
                        let forms: Vec<String> = entity.getattr("forms")?.extract()?;
                        multiple.insert(id.clone(), different_legal_forms(&forms));
                    }
                    if multiple[&id] {
                        splits.push((format!("{a}:{b}"), label.extract()?, value.clone(), a + 1));
                    }
                }
                groups.entry(id).or_default().insert(value);
            }
            "SECRET" => {
                secrets.insert(id);
            }
            "INN" | "OGRN" | "CARD" if near_unit(&slice(b, b.saturating_add(20))?) => {
                hints.push((
                    format!("{label} · {currency}"),
                    format!("#occurrence-{a}:{b}"),
                ));
            }
            _ => {}
        }
    }
    for values in groups.into_values() {
        if different_legal_forms(&values) {
            let variants = values.into_iter().collect::<Vec<_>>().join(" / ");
            hints.push((format!("{mixed} · {variants}"), "#split".to_owned()));
        }
    }
    let mut gold = vec![];
    if !secrets.is_empty() {
        for (id, _) in entities.iter() {
            let id: String = id.extract()?;
            if secrets.contains(&id) {
                let first = match names.get_item(&id)? {
                    Some(labels) => labels.get_item(0)?.extract()?,
                    None => secret.to_owned(),
                };
                gold.push((id, first));
            }
        }
    }
    Ok((hints, splits, gold))
}

#[pyfunction]
pub(super) fn unchecked_items<'py>(
    items: &Obj<'py>,
    current: &str,
    seq: usize,
) -> PyResult<Vec<Obj<'py>>> {
    let (mut following, mut previous) = (vec![], vec![]);
    for item in items.try_iter()? {
        let item = item?;
        if item.getattr("kind")?.eq("input")?
            && item.getattr("status")?.eq("done")?
            && !item.getattr("excluded")?.is_truthy()?
            && !item.getattr("reviewed_at")?.is_truthy()?
            && !item.getattr("id")?.eq(current)?
        {
            if item.getattr("seq")?.extract::<usize>()? < seq {
                previous.push(item);
            } else {
                following.push(item);
            }
        }
    }
    following.extend(previous);
    Ok(following)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(review_reasons, m)?)?;
    m.add_function(wrap_pyfunction!(review_suggestions, m)?)?;
    m.add_function(wrap_pyfunction!(unchecked_items, m)?)?;
    Ok(())
}
