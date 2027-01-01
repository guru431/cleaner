//! Administration of local and cloud models. Only the explicit check routes
//! perform a probe. They never accept the message body from a browser form.
use super::{
    Dict, Obj,
    admin::{http_error, local_fields},
    message,
};
use crate::service::fields;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};

fn error_text<'py>(tr: &Obj<'py>, error: &PyErr) -> PyResult<Obj<'py>> {
    let py = tr.py();
    py.import("cleaner.web.i18n")?
        .call_method1("error_text", (tr, error.value(py).str()?))
}

fn checked_settings(tr: &Obj<'_>, result: PyResult<()>, label: &str) -> PyResult<()> {
    match result {
        Err(err) if err.is_instance_of::<PyValueError>(tr.py()) => {
            let text = message(tr, label, [("detail", error_text(tr, &err)?)])?;
            Err(http_error(tr.py(), 400, &text)?)
        }
        other => other,
    }
}

#[pyfunction]
fn store_local(repo: &Obj<'_>, actor: &str, form: &Dict<'_>, tr: &Obj<'_>) -> PyResult<()> {
    let py = repo.py();
    let engines = py.import("cleaner.engines")?;
    let settings = local_fields(form, &engines.getattr("LocalSettings")?)?;
    let result = engines
        .call_method1("save_local_settings", (repo, settings))
        .map(|_| ());
    checked_settings(tr, result, "Адрес отклонён: {detail}")?;
    repo.call_method(
        "audit",
        ("settings_changed", actor),
        Some(&fields!(py,"section"=>"local_llm")),
    )?;
    Ok(())
}

#[pyfunction]
fn store_provider(
    repo: &Obj<'_>,
    actor: &str,
    id: &str,
    form: &Dict<'_>,
    tr: &Obj<'_>,
) -> PyResult<()> {
    let py = repo.py();
    let ui = py.import("cleaner.web.routes_settings")?;
    let protocols = ui
        .getattr("PROTOCOL_NAMES")?
        .cast::<PyDict>()?
        .keys()
        .extract::<Vec<String>>()?;
    let auth = ui
        .getattr("AUTH_NAMES")?
        .cast::<PyDict>()?
        .keys()
        .extract::<Vec<String>>()?;
    let cloud = py.import("cleaner.egress.cloud")?;
    let result = super::config::save_provider(
        repo,
        actor,
        id,
        form,
        protocols.into_iter().collect(),
        auth.into_iter().collect(),
        cloud.as_any(),
    );
    checked_settings(tr, result, "Подключение не сохранено: {detail}")
}

fn local_probe(engines: &Obj<'_>, tr: &Obj<'_>) -> PyResult<(String, bool)> {
    let py = engines.py();
    let detail = if engines.is_none() {
        tr.call1(("локальная модель не подключена к приложению",))?
    } else {
        let prompt = fields!(py,"role"=>"user","content"=>"Ответь одним словом: готово");
        let messages = PyList::new(py, [prompt])?;
        let limit = fields!(py,"max_tokens"=>16);
        let result = engines
            .call_method0("client")
            .and_then(|client| client.call_method("complete", (messages,), Some(&limit)));
        match result {
            Ok(_) => return Ok((tr.call1(("Локальная модель ответила.",))?.extract()?, false)),
            Err(err)
                if err.is_instance(
                    py,
                    &py.import("cleaner.core.detect.base")?
                        .getattr("DetectorError")?,
                ) || err.is_instance(
                    py,
                    &py.import("cleaner.core.detect.llm")?
                        .getattr("CompletionError")?,
                ) =>
            {
                error_text(tr, &err)?
            }
            Err(err) => return Err(err),
        }
    };
    Ok((
        message(tr, "Проверка не прошла: {detail}", [("detail", detail)])?,
        true,
    ))
}

#[pyfunction]
fn local_page<'py>(state: &Obj<'py>, tr: &Obj<'py>, probe: bool) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let engines = state.getattr("engines")?;
    let (result, failed) = if probe {
        local_probe(&engines, tr)?
    } else {
        Default::default()
    };
    let status = if engines.is_none() {
        fields!(py,"key"=>false,"models"=>PyDict::new(py)).into_any()
    } else {
        engines.call_method0("status")?
    };
    let current = py
        .import("cleaner.engines")?
        .call_method1("local_settings", (&repo,))?;
    Ok(
        fields!(py,"current"=>current,"status"=>status,"result"=>result,"failed"=>failed,"defaults"=>repo.call_method0("layer_defaults")?),
    )
}

fn provider_probe(
    state: &Obj<'_>,
    id: &str,
    model: &str,
    tr: &Obj<'_>,
) -> PyResult<(String, bool, String)> {
    let py = state.py();
    let provider = state.getattr("repo")?.call_method1("provider", (id,))?;
    if provider.is_none() {
        return Err(http_error(py, 404, "Подключение не найдено")?);
    }
    if !provider.getattr("models")?.contains(model)? {
        return Err(http_error(
            py,
            400,
            "Выберите модель из списка подключения",
        )?);
    }
    let name = provider.getattr("name")?;
    match state
        .getattr("service")?
        .call_method1("check_provider", (provider, model))
    {
        Err(err)
            if err.is_instance(py, &py.import("cleaner.egress")?.getattr("ProviderError")?) =>
        {
            // The provider detail is for this response only, never the audit.
            let detail = err.value(py).getattr("detail")?.extract()?;
            Ok((
                format!("«{name}», {model}: {}", error_text(tr, &err)?),
                true,
                detail,
            ))
        }
        Err(err) if err.is_instance_of::<PyValueError>(py) => Ok((
            format!("«{name}»: {}", error_text(tr, &err)?),
            true,
            String::new(),
        )),
        Err(err) => Err(err),
        Ok(answer) => {
            let answer = if answer.is_truthy()? {
                answer
            } else {
                tr.call1(("(пустой ответ)",))?
            };
            let fields = fields!(py,"provider"=>name,"model"=>model,"answer"=>answer);
            let result = tr.call(("«{provider}», {model} ответил: {answer}",), Some(&fields))?;
            Ok((result.extract()?, false, String::new()))
        }
    }
}

#[pyfunction]
fn provider_page<'py>(
    state: &Obj<'py>,
    tr: &Obj<'py>,
    probe: Option<(&str, &str)>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let (result, failed, detail) = match probe {
        None => Default::default(),
        Some((id, model)) => provider_probe(state, id, model, tr)?,
    };
    let repo = state.getattr("repo")?;
    let providers = repo.call_method0("providers")?;
    let usage = PyDict::new(py);
    for provider in providers.try_iter()? {
        let provider = provider?;
        usage.set_item(
            provider.getattr("id")?,
            repo.call_method1("provider_usage", (provider,))?,
        )?;
    }
    Ok(
        fields!(py,"providers"=>providers,"usage"=>usage,"result"=>result,"failed"=>failed,"detail"=>detail),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(store_local, m)?)?;
    m.add_function(wrap_pyfunction!(store_provider, m)?)?;
    m.add_function(wrap_pyfunction!(local_page, m)?)?;
    m.add_function(wrap_pyfunction!(provider_page, m)?)
}
