//! Model window deduplication and position mapping. The model and tokenizer
//! remain behind the application's serialized inference boundary.
use indexmap::IndexSet;
use pyo3::{
    exceptions::{PyException, PyValueError},
    prelude::*,
    sync::PyOnceLock,
    types::{PyDict, PyFloat, PyInt, PyList, PyTuple},
};

use crate::policy;

type Obj<'py> = Bound<'py, PyAny>;
type List<'py> = Bound<'py, PyList>;
type Dict<'py> = Bound<'py, PyDict>;

type Windows = (Vec<String>, Vec<(i64, usize)>);

// Publish only a complete pair. A failed initialization is retried on the
// next request. Waiting threads release the GIL while a loader imports torch.
#[pyclass(frozen, module = "cleaner.core.detect.ner_models")]
struct NerModels {
    #[pyo3(get)]
    models_dir: Py<PyAny>,
    cached: PyOnceLock<Py<PyAny>>,
}

#[pymethods]
impl NerModels {
    #[new]
    fn new(models_dir: Py<PyAny>) -> Self {
        Self {
            models_dir,
            cached: PyOnceLock::new(),
        }
    }

    fn layer(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let layer = self.cached.get_or_try_init(py, || self.load(py))?;
        Ok(layer.clone_ref(py))
    }
}

impl NerModels {
    fn load(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let module = py.import("cleaner.core.detect.ner_models")?;
        let error = module.getattr("DetectorError")?;
        let mut missing = vec![];
        let mut models = vec![];
        for (dir, factory) in [
            ("RUBERT_DIR", "RubertTagger"),
            ("GLINER_DIR", "GlinerTagger"),
        ] {
            let name = module.getattr(dir)?;
            let path = self
                .models_dir
                .bind(py)
                .call_method1("joinpath", (&name,))?;
            if !path.call_method0("is_dir")?.is_truthy()? {
                missing.push(name.extract::<String>()?);
            }
            models.push((factory, path));
        }
        if !missing.is_empty() {
            let name = missing.join(", ");
            let message = format!(
                "Слой 4 недоступен: модели не загружены ({name}); выполните models download"
            );
            return Err(PyErr::from_value(error.call1((message,))?));
        }
        let taggers = PyList::empty(py);
        for (factory, path) in models {
            match module.call_method1(factory, (path,)) {
                Ok(tagger) => taggers.append(tagger)?,
                Err(err) if err.is_instance_of::<PyException>(py) => {
                    let name = err.get_type(py).getattr("__name__")?;
                    module
                        .getattr("log")?
                        .call_method1("error", ("загрузка моделей слоя 4: %s", name))?;
                    return Err(PyErr::from_value(error.call1((
                        "Слой 4 недоступен: модели не загружаются; сверьте их командой models verify",
                    ))?));
                }
                Err(err) => return Err(err),
            }
        }
        Ok(module.call_method1("NerLayer", (taggers,))?.unbind())
    }
}

fn report(progress: &Obj<'_>, model: &str, done: usize, total: usize) -> PyResult<()> {
    if progress.is_truthy()? {
        progress.call1((model, done, total))?;
    }
    Ok(())
}

// Each model call retains the existing host lock. Never hold it while
// reporting progress, or while serving the other tagger between batches.
fn exclusive<T>(lock: &Obj<'_>, work: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    lock.call_method0("acquire")?;
    let result = work();
    lock.call_method0("release")?;
    result
}

// Results are shared only inside this document, and every window keeps its own offsets.
#[pyfunction]
fn tag_rubert<'py>(
    pipe: &Obj<'py>,
    text: &Obj<'py>,
    lock: &Obj<'py>,
    progress: &Obj<'py>,
    factory: &Obj<'py>,
) -> PyResult<List<'py>> {
    let py = pipe.py();
    if text
        .extract::<&str>()?
        .trim_matches(crate::text::space)
        .is_empty()
    {
        return Ok(PyList::empty(py));
    }
    let chunks = exclusive(lock, || {
        let parameters = pipe
            .getattr("_preprocess_params")?
            .cast::<PyDict>()?
            .copy()?;
        parameters.set_item("is_split_into_words", false)?;
        let iterator = pipe.call_method("preprocess", (text,), Some(&parameters))?;
        Ok(py
            .get_type::<PyList>()
            .call1((iterator,))?
            .cast_into::<PyList>()?)
    })?;
    let cache = PyDict::new(py);
    let output = PyList::empty(py);
    for chunk in &chunks {
        let logits = exclusive(lock, || {
            let mut keys = vec![];
            for name in pipe
                .getattr("tokenizer")?
                .getattr("model_input_names")?
                .try_iter()?
            {
                let name = name?;
                if chunk.contains(&name)? {
                    keys.push(
                        chunk
                            .get_item(name)?
                            .call_method0("numpy")?
                            .call_method0("tobytes")?,
                    );
                }
            }
            let tokens = PyTuple::new(py, keys)?;
            if let Some(value) = cache.get_item(&tokens)? {
                return Ok(value);
            }
            let value = pipe
                .call_method1("forward", (chunk.call_method0("copy")?,))?
                .get_item("logits")?;
            cache.set_item(tokens, &value)?;
            Ok(value)
        })?;
        let row = py.get_type::<PyDict>().call1((&chunk,))?;
        row.set_item("logits", logits)?;
        output.append(row)?;
        if chunks.len() > 1 {
            report(progress, "RuBERT", output.len(), chunks.len())?;
        }
    }
    let entities = exclusive(lock, || {
        let options = pipe.getattr("_postprocess_params")?;
        pipe.call_method("postprocess", (output,), Some(options.cast::<PyDict>()?))
    })?;
    model_entities(factory, entities.cast::<PyList>()?, None)
}

#[pyfunction]
fn tag_gliner<'py>(
    model: &Obj<'py>,
    text: &str,
    lock: &Obj<'py>,
    labels: &Obj<'py>,
    threshold: f64,
    progress: &Obj<'py>,
    factory: &Obj<'py>,
) -> PyResult<List<'py>> {
    let py = model.py();
    let size = 200.min(
        model
            .getattr("config")?
            .getattr("max_len")?
            .extract::<usize>()?,
    );
    let splitter = model.getattr("data_processor")?.getattr("words_splitter")?;
    let mut tokens = vec![];
    for token in splitter.call1((text,))?.try_iter()? {
        let token = token?;
        tokens.push((token.get_item(1)?.extract()?, token.get_item(2)?.extract()?));
    }
    let offsets =
        crate::detectors::ner::windows(text, size, 40.min(size.saturating_sub(1)), Some(tokens))
            .ok_or_else(|| PyValueError::new_err("invalid GLiNER window"))?;
    let (unique, order) = unique_windows(py, text, offsets)?;
    let predictions = PyList::empty(py);
    for batch in unique.chunks(4) {
        let options = PyDict::new(py);
        options.set_item("threshold", threshold)?;
        options.set_item("batch_size", batch.len())?;
        let rows = exclusive(lock, || {
            let names = py.get_type::<PyList>().call1((labels,))?;
            model.call_method(
                "inference",
                (PyList::new(py, batch)?, names),
                Some(&options),
            )
        })?;
        let mut results = rows.try_iter()?;
        let mismatch = || PyValueError::new_err("unexpected GLiNER batch length");
        for _ in batch {
            predictions.append(results.next().ok_or_else(mismatch)??)?;
        }
        if results.next().transpose()?.is_some() {
            return Err(mismatch());
        }
        if unique.len() > 4 {
            report(progress, "GLiNER", predictions.len(), unique.len())?;
        }
    }
    model_entities(factory, &predictions, Some(order))
}

#[pyfunction]
fn unique_windows(py: Python<'_>, text: &str, offsets: Vec<(usize, usize)>) -> PyResult<Windows> {
    py.detach(|| {
        let bytes: Vec<_> = text
            .char_indices()
            .map(|(i, _)| i)
            .chain([text.len()])
            .collect();
        let mut unique = IndexSet::new();
        let mut order = Vec::with_capacity(offsets.len());
        for (start, end) in offsets {
            if end < start || end >= bytes.len() {
                return Err(PyValueError::new_err("invalid model window"));
            }
            let (index, _) = unique.insert_full(&text[bytes[start]..bytes[end]]);
            order.push((start as i64, index));
        }
        Ok((unique.into_iter().map(str::to_owned).collect(), order))
    })
}

// Convert scores and offsets through the same numeric protocol as Python's
// int and float. Torch pipelines may supply numpy scalars rather than ints.
#[pyfunction]
fn model_entities<'py>(
    factory: &Obj<'py>,
    results: &List<'py>,
    order: Option<Vec<(i64, usize)>>,
) -> PyResult<List<'py>> {
    let py = factory.py();
    let int = py.get_type::<PyInt>();
    let float = py.get_type::<PyFloat>();
    let entities = PyList::empty(py);
    let convert = |rows: &Obj<'py>, offset: i64, category: &str| -> PyResult<()> {
        for row in rows.try_iter()? {
            let row = row?;
            let position = |key: &str| -> PyResult<i64> {
                int.call1((row.get_item(key)?,))?
                    .extract::<i64>()?
                    .checked_add(offset)
                    .ok_or_else(|| PyValueError::new_err("invalid model offset"))
            };
            entities.append(factory.call1((
                position("start")?,
                position("end")?,
                row.get_item(category)?.str()?,
                float.call1((row.get_item("score")?,))?,
            ))?)?;
        }
        Ok(())
    };
    if let Some(order) = order {
        for (start, index) in order {
            convert(&results.get_item(index)?, start, "label")?;
        }
    } else {
        convert(results, 0, "entity_group")?;
    }
    Ok(entities)
}

type Triple<'py> = (
    Bound<'py, PyTuple>,
    Bound<'py, PyTuple>,
    Bound<'py, PyTuple>,
);

#[pyfunction]
fn dictionary_key<'py>(ctx: &Obj<'py>, columns: &Dict<'py>) -> PyResult<Triple<'py>> {
    let py = ctx.py();
    let forms = PyList::empty(py);
    let modes = PyList::empty(py);
    let values = PyList::empty(py);
    let add = |value: &Obj<'py>, kind: &Obj<'py>| -> PyResult<()> {
        forms.append(value)?;
        let row = columns.as_any().get_item(kind)?;
        let row = row.cast::<PyTuple>()?;
        modes.append(row.get_item(0)?)?;
        values.append(row.get_item(1)?)
    };
    for entry in ctx.getattr("settings")?.getattr("always")?.try_iter()? {
        let entry = entry?;
        let kind = entry.getattr("type")?;
        add(&entry.getattr("value")?, &kind)?;
        for alias in entry.getattr("aliases")?.try_iter()? {
            add(&alias?, &kind)?;
        }
    }
    for pair in ctx.getattr("known")?.try_iter()? {
        let (form, kind) = pair?.extract::<(Obj<'py>, Obj<'py>)>()?;
        add(&form, &kind)?;
    }
    for row in ctx.getattr("manual")?.try_iter()? {
        let (form, kind, bounds) = row?.extract::<(Obj<'py>, Obj<'py>, Obj<'py>)>()?;
        forms.append(form)?;
        modes.append(bounds)?;
        values.append(columns.as_any().get_item(kind)?.get_item(2)?)?;
    }
    Ok((forms.to_tuple(), modes.to_tuple(), values.to_tuple()))
}

pub(crate) fn split_config<'py>(
    state: &Obj<'py>,
    text: &Obj<'py>,
    spans: &List<'py>,
) -> PyResult<(Vec<crate::surrogates::Match>, List<'py>)> {
    let mut hits = vec![];
    let pending = PyList::empty(state.py());
    let entities = state.getattr("entities")?;
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    for span in spans {
        let start = span.getattr("start")?.extract::<isize>()?;
        let end = span.getattr("end")?.extract::<isize>()?;
        let value = text.get_item(pyo3::types::PySlice::new(state.py(), start, end, 1))?;
        if let Some(token) = table.get_item(&value)?
            && token.getattr("kind")?.eq("label")?
            && entities
                .get_item(token.getattr("entity_id")?)?
                .getattr("type")?
                .eq("SECRET")?
        {
            hits.push((start as usize, end as usize, value.extract()?));
        } else {
            pending.append(span)?;
        }
    }
    Ok((hits, pending))
}

type Detections<'py> = (List<'py>, List<'py>, List<'py>);

fn ranges(spans: &List<'_>) -> PyResult<Vec<(usize, usize)>> {
    spans
        .iter()
        .map(|s| Ok((s.getattr("start")?.extract()?, s.getattr("end")?.extract()?)))
        .collect()
}

// Before calling the second pass, verify that strict configuration values
// are covered. If it sees a formerly hidden NER candidate, restore that
// candidate to the final merge even when the second model returns nothing.
pub(crate) fn model_passes<'py>(
    text: &Obj<'py>,
    state: &Obj<'py>,
    layers: &Obj<'py>,
    config: &List<'py>,
    splits: &List<'py>,
    callbacks: (impl Fn() -> PyResult<Obj<'py>>, &Obj<'py>, &Obj<'py>),
    detect: impl Fn(&List<'py>) -> PyResult<(List<'py>, List<'py>)>,
) -> PyResult<Detections<'py>> {
    let (context, visible, strict_error) = callbacks;
    let py = text.py();
    let cached = layers.getattr("cached")?;
    let ner = layers.getattr("ner")?;
    let llm = layers.getattr("llm")?;
    let mut extra = if !cached.is_none() {
        py.get_type::<PyList>()
            .call1((&cached,))?
            .cast_into::<PyList>()?
    } else if !ner.is_none() {
        ner.call_method1("detect", (text, context()?))?
            .cast_into::<PyList>()?
    } else {
        PyList::empty(py)
    };
    let required = ranges(config)?;
    let run = |hits: &List<'py>| -> PyResult<(List<'py>, List<'py>)> {
        let all = hits.get_slice(0, hits.len());
        all.call_method1("extend", (config,))?;
        all.call_method1("extend", (splits,))?;
        let (resolved, found) = detect(&all)?;
        if !required.is_empty() && !policy::covered(&required, &ranges(&resolved)?) {
            return Err(PyErr::from_value(strict_error.call1((
                "Исключение из очистки оставляет значение .env открытым",
            ))?));
        }
        Ok((resolved, found))
    };
    if cached.is_none() && !llm.is_none() {
        let first = visible.call1((text, &extra))?.cast_into::<PyList>()?;
        let (resolved, found) = run(&first)?;
        let mut replacements = Vec::with_capacity(resolved.len());
        for span in &resolved {
            replacements.push((
                span.getattr("start")?.extract()?,
                span.getattr("end")?.extract()?,
                span.getattr("surrogate")?.extract()?,
            ));
        }
        let sanitized = crate::text::replace(text.extract::<&str>()?, &replacements)
            .ok_or_else(|| PyValueError::new_err("invalid span"))?;
        let second = llm.call_method1("find", (text, sanitized, state))?;
        if !second.is_truthy()? && first.len() == extra.len() {
            return Ok((resolved, found, extra));
        }
        let all = extra.get_slice(0, extra.len());
        all.call_method1("extend", (second,))?;
        extra = all;
    }
    let (resolved, found) = run(&extra)?;
    Ok((resolved, found, extra))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<NerModels>()?;
    m.add_function(wrap_pyfunction!(tag_rubert, m)?)?;
    m.add_function(wrap_pyfunction!(tag_gliner, m)?)?;
    m.add_function(wrap_pyfunction!(unique_windows, m)?)?;
    m.add_function(wrap_pyfunction!(model_entities, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_key, m)?)?;
    Ok(())
}
