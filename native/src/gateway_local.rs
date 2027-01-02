//! Payloads, completion status and OCR validation for the local gateway.
//! The Python adapter owns the HTTP connection, credentials and sleep callback.
use super::*;
use crate::text::space;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use pyo3::exceptions::PyOverflowError;
use std::sync::Mutex;

const OCR_BYTES: usize = 20 * 1024 * 1024;
const OCR_ATTEMPTS: usize = 10;
const OCR_TOKENS: usize = 16_384;
const OCR_TOO_LARGE: &str =
    "изображение страницы больше пределов распознавания (20 МБ, 12 000 точек по стороне)";
const OCR_EMPTY: &str = "на странице не распознано ни одного знака";
// HunyuanOCR expects an empty system prompt and the image before the text.
// Keep the wording from translate/prompts/ocr_extract_hunyuan_v1.txt.
const OCR_PROMPT: &str = concat!(
    "Extract all information from the document image and represent it as Markdown.\n",
    "Tables must be expressed in HTML with <table>/<tr>/<td>; use colspan/rowspan for merged cells.\n",
    "Formulas must use LaTeX inline (e.g. $E=mc^2$).\n",
    "Preserve the original languages — do NOT translate.\n",
    "Follow the natural reading order (top-to-bottom, left-to-right; for multi-column layouts complete one column ",
    "before moving to the next).\n",
    "For text visible under stamps or seals, transcribe it normally.\n",
    "Output only the Markdown body — no preamble, no commentary.",
);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ocr,
    Vision,
    Complete,
    Chat,
}

#[pyfunction]
fn local_request<'py>(
    model: &str,
    messages: &Obj<'py>,
    limit: &Obj<'py>,
    stream: bool,
    schema: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = messages.py();
    let body = PyDict::new(py);
    body.set_item("model", model)?;
    body.set_item("messages", messages)?;
    body.set_item("temperature", 0)?;
    body.set_item("max_tokens", limit)?;
    if stream {
        body.set_item("stream", true)?;
    }
    if !schema.is_none() {
        let options = record!(py,"name"=>"cleaner","schema"=>schema,"strict"=>true);
        body.set_item(
            "response_format",
            record!(py,"type"=>"json_schema","json_schema"=>options),
        )?;
    }
    Ok(body)
}

#[pyfunction]
fn local_ocr_request<'py>(
    py: Python<'py>,
    model: &str,
    image: &[u8],
    mime: &str,
    limit: usize,
    prompt: Option<&str>,
) -> PyResult<Obj<'py>> {
    let Some(prompt) = prompt else {
        return Ok(record!(py,"model"=>model,"image"=>py.detach(||STANDARD.encode(image))));
    };
    let url = py.detach(|| {
        let mut url = format!("data:{mime};base64,");
        STANDARD.encode_string(image, &mut url);
        url
    });
    let content = PyList::new(
        py,
        [
            record!(py,"type"=>"image_url","image_url"=>record!(py,"url"=>url)),
            block("text", &text(py, prompt))?,
        ],
    )?;
    let messages = PyList::new(
        py,
        [
            record!(py,"role"=>"system","content"=>""),
            record!(py,"role"=>"user","content"=>content),
        ],
    )?;
    Ok(record!(py,"model"=>model,"temperature"=>0,"max_tokens"=>limit,"messages"=>messages))
}

fn error(class: &Obj<'_>, code: &str, message: &str) -> PyErr {
    match class.call1((code, message)) {
        Ok(error) => PyErr::from_value(error),
        Err(error) => error,
    }
}

#[pyfunction]
fn local_status(status: u16, errors: &Obj<'_>) -> PyResult<()> {
    match status {
        401 | 403 => Err(error(
            errors,
            "auth",
            &format!("шлюз отклонил ключ ({status})"),
        )),
        400.. => Err(error(errors, "http", &format!("шлюз ответил {status}"))),
        _ => Ok(()),
    }
}

#[pyfunction]
pub(super) fn local_stream_status(status: u16, errors: &Obj<'_>) -> PyResult<()> {
    local_status(status, errors)?;
    if (300..400).contains(&status) {
        return Err(error(
            errors,
            "http",
            &format!("локальная модель ответила {status}"),
        ));
    }
    Ok(())
}

// iter_bytes already returns decoded bytes. Only the original status and
// Retry-After affect the result. Never decompress the collected body twice.
#[pyfunction]
fn local_reply<'py>(
    response: &Obj<'py>,
    limit: usize,
    errors: &Obj<'py>,
) -> PyResult<(u16, Bound<'py, PyBytes>, Obj<'py>)> {
    let status = response.getattr("status_code")?.extract()?;
    let body =
        match transport::agent_body(&response.call_method0("iter_bytes")?, limit, true, vec![]) {
            Err(err) if err.is_instance_of::<PyOverflowError>(response.py()) => {
                return Err(error(
                    errors,
                    "bad_response",
                    "Превышен предел размера ответа локальной модели",
                ));
            }
            result => result?,
        };
    let retry = response
        .getattr("headers")?
        .call_method1("get", ("Retry-After", "10"))?;
    Ok((status, body, retry))
}

// Use the same JSON decoder as the client, including escaped strings, large
// integers and malformed input. Some providers return a clipped layout array.
fn layout_only(py: Python<'_>, text: &str) -> PyResult<bool> {
    let s = text.trim_matches(space);
    if !s.starts_with('[') || !s.contains("layout_type") {
        return Ok(false);
    }
    let blocks = match py.import("json")?.call_method1("loads", (s,)) {
        Ok(value) => value,
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            return Ok(!s.contains("\"text\"") && !s.contains("\"content\""));
        }
        Err(e) => return Err(e),
    };
    let Ok(items) = blocks.cast::<PyList>() else {
        return Ok(false);
    };
    for block in items.iter() {
        if !block.is_instance_of::<PyDict>() {
            return Ok(false);
        }
        for key in ["text", "content", "markdown"] {
            if let Some(value) = member(&block, key)?
                && value.is_truthy()?
                && !value.str()?.to_str()?.trim_matches(space).is_empty()
            {
                return Ok(false);
            }
        }
    }
    Ok(!items.is_empty())
}

fn retry_after(value: &Obj<'_>) -> PyResult<f64> {
    let seconds = match value.py().get_type::<PyInt>().call1((value,)) {
        Ok(value) => value,
        Err(e) if e.is_instance_of::<PyValueError>(value.py()) => return Ok(10.0),
        Err(e) => return Err(e),
    };
    if seconds.lt(1)? {
        return Ok(1.0);
    }
    if seconds.gt(60)? {
        return Ok(60.0);
    }
    seconds.extract()
}

fn local_result<'py>(
    status: u16,
    raw: &Obj<'py>,
    mode: Mode,
    retry: &Obj<'py>,
    errors: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = raw.py();
    match (mode, status) {
        (Mode::Ocr | Mode::Vision, 413) => {
            return Err(error(errors, "ocr_too_large", OCR_TOO_LARGE));
        }
        (Mode::Ocr, 400) => {
            return Err(error(
                errors,
                "ocr_bad_image",
                "распознавание не приняло изображение",
            ));
        }
        (Mode::Ocr, 422) => return Err(error(errors, "ocr_empty", OCR_EMPTY)),
        _ => {}
    }
    let busy = mode == Mode::Ocr && status == 503;
    if !busy {
        local_status(status, errors)?
    }
    let body = match py.import("json")?.call_method1("loads", (raw,)) {
        Ok(value) => value,
        Err(e) if e.is_instance_of::<PyValueError>(py) => py.None().into_bound(py),
        Err(e) => return Err(e),
    };
    if busy {
        if matches!(label(&field(&body, "code")?)?, "loading" | "overloaded") {
            return Ok(retry_after(retry)?.into_pyobject(py)?.into_any());
        }
        local_status(status, errors)?;
    }
    if mode == Mode::Ocr {
        let value = field(&body, "markdown")?;
        if !value.is_instance_of::<PyString>() {
            return Err(error(
                errors,
                "bad_response",
                "ответ распознавания не разбирается",
            ));
        }
        if label(&value)?.trim_matches(space).is_empty() {
            return Err(error(errors, "ocr_empty", OCR_EMPTY));
        }
        return Ok(value);
    }
    let invalid = || error(errors, "bad_response", "ответ шлюза не разбирается");
    let choice = rows(&field(&body, "choices")?).next().ok_or_else(invalid)?;
    let message = field(&choice, "message")?;
    if !message.is_instance_of::<PyDict>() {
        return Err(invalid());
    }
    let content = field(&message, "content")?;
    let value = label(&content)?;
    let end = field(&choice, "finish_reason")?;
    let reason = label(&end)?;
    let empty = value.trim_matches(space).is_empty();
    if mode == Mode::Vision {
        if reason == "length" {
            return Err(error(
                errors,
                "ocr_truncated",
                "распознанный текст страницы обрезан по длине ответа модели",
            ));
        }
        if reason == "content_filter" {
            return Err(error(
                errors,
                "ocr_truncated",
                "фильтр модели прервал распознавание страницы",
            ));
        }
        if empty || layout_only(py, value)? {
            return Err(error(errors, "ocr_empty", OCR_EMPTY));
        }
        return Ok(content);
    }
    if empty || mode == Mode::Complete {
        if reason == "content_filter" {
            return Err(error(
                errors,
                "content_filter",
                "Ответ ограничен фильтром провайдера",
            ));
        }
        if reason == "length" {
            return Err(error(
                errors,
                "length",
                "ответ локальной модели обрезан по длине",
            ));
        }
        if empty {
            return Err(error(
                errors,
                "empty",
                "локальная модель вернула пустой ответ",
            ));
        }
    }
    let truncated = if reason == "content_filter" {
        end
    } else {
        (reason == "length")
            .into_pyobject(py)?
            .to_owned()
            .into_any()
    };
    Ok((content, truncated).into_pyobject(py)?.into_any())
}

fn post<'py>(
    client: &Obj<'py>,
    url: &str,
    body: &Obj<'py>,
    timeout: &Obj<'py>,
    mode: Mode,
) -> PyResult<Obj<'py>> {
    let (status, data, retry): (u16, Obj<'_>, Obj<'_>) = client
        .call_method1("_post", (url, body, timeout))?
        .extract()?;
    let module = client.py().import("cleaner.local_llm")?;
    local_result(
        status,
        &data,
        mode,
        &retry,
        &module.getattr("LocalLLMError")?,
    )
}

#[pyfunction]
fn local_chat<'py>(
    client: &Obj<'py>,
    messages: &Obj<'py>,
    limit: &Obj<'py>,
    schema: &Obj<'py>,
    strict: bool,
) -> PyResult<Obj<'py>> {
    let config = client.getattr("config")?;
    let body = local_request(
        config.getattr("model")?.extract()?,
        messages,
        limit,
        false,
        schema,
    )?;
    let url = format!("{}/chat/completions", client.getattr("_base")?);
    // Detection and risk require a complete answer. A consultation may display
    // an incomplete answer together with its reason.
    let result = post(
        client,
        &url,
        &body,
        &config.getattr("timeout")?,
        if strict { Mode::Complete } else { Mode::Chat },
    )?;
    if strict {
        result.get_item(0)
    } else {
        Ok(result)
    }
}

#[pyfunction]
fn local_ocr_url(base: &str) -> String {
    let root = base.strip_suffix("/v1").unwrap_or(base);
    format!("{root}/pages/ocr")
}

#[pyfunction]
fn local_ocr<'py>(client: &Obj<'py>, image: &[u8], mime: &str) -> PyResult<Obj<'py>> {
    let py = client.py();
    let module = py.import("cleaner.local_llm")?;
    let errors = module.getattr("LocalLLMError")?;
    if !matches!(mime, "image/png" | "image/jpeg") {
        return Err(error(
            &errors,
            "ocr_format",
            "распознаются только изображения PNG и JPEG",
        ));
    }
    if image.len() > OCR_BYTES {
        return Err(error(&errors, "ocr_too_large", OCR_TOO_LARGE));
    }
    let vision = client.getattr("config")?.getattr("ocr_model")?;
    let (model, mode, prompt) = if vision.is_truthy()? {
        (vision, Mode::Vision, Some(OCR_PROMPT))
    } else {
        (module.getattr("OCR_MODEL")?, Mode::Ocr, None)
    };
    let body = local_ocr_request(py, model.extract()?, image, mime, OCR_TOKENS, prompt)?;
    let url = client.getattr("ocr_url")?;
    let timeout = module.getattr("OCR_TIMEOUT")?;
    for _ in 0..OCR_ATTEMPTS {
        let result = post(client, url.extract()?, &body, &timeout, mode)?;
        if result.is_instance_of::<PyString>() {
            return Ok(result);
        }
        client.call_method1("_sleep", (result,))?;
    }
    Err(error(
        &errors,
        "unavailable",
        "очередь распознавания занята слишком долго",
    ))
}

#[pyfunction]
fn local_client<'py>(engines: &Obj<'py>, settings: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = engines.py();
    let module = py.import("cleaner.engines")?;
    let settings = if settings.is_none() {
        crate::storage::local_settings(
            &engines.getattr("repo")?,
            &module.getattr("LocalSettings")?,
        )?
    } else {
        settings.clone()
    };
    let key = engines.getattr("key")?;
    let rejected = |message: String| -> PyResult<_> {
        Err(PyErr::from_value(
            module.call_method1("DetectorError", (message,))?,
        ))
    };
    if !key.is_truthy()? {
        return rejected(format!(
            "Локальная модель недоступна: в окружении службы не задан ключ шлюза {}",
            module.getattr("GATEWAY_KEY_ENV")?
        ));
    }
    // Validate before the cache lookup: authorization may have changed even
    // if the endpoint, model, key and existing HTTP client are unchanged.
    let url = settings.getattr("url")?;
    if let Err(err) = module.call_method1("check_address", (&url, settings.getattr("trusted")?)) {
        if err.is_instance_of::<PyValueError>(py) {
            return rejected(format!(
                "Адрес локальной модели отклонён: {}",
                err.value(py)
            ));
        }
        return Err(err);
    }
    let options = PyDict::new(py);
    options.set_item("ocr_model", settings.getattr("ocr_model")?)?;
    let config = module.call_method(
        "LocalLLMConfig",
        (url, settings.getattr("model")?, key),
        Some(&options),
    )?;
    let mut cached = locked(py, &engines.cast::<ModelEngines>()?.get().client)?;
    if let Some(current) = cached.as_ref()
        && current.bind(py).getattr("config")?.eq(&config)?
    {
        return Ok(current.bind(py).clone());
    }
    let client = module.call_method1("LocalLLM", (config, engines.getattr("_transport")?))?;
    *cached = Some(client.clone().unbind());
    Ok(client)
}

#[pyfunction]
fn local_layer<'py>(engines: &Obj<'py>, risk: bool) -> PyResult<Obj<'py>> {
    let py = engines.py();
    let module = py.import("cleaner.engines")?;
    let settings = crate::storage::local_settings(
        &engines.getattr("repo")?,
        &module.getattr("LocalSettings")?,
    )?;
    let client = engines.call_method1("client", (&settings,))?;
    let options = PyDict::new(py);
    options.set_item("send_schema", settings.getattr("schema")?)?;
    if risk {
        let check = module.getattr("risk")?.getattr("check")?;
        py.import("functools")?
            .call_method("partial", (check, client), Some(&options))
    } else {
        module.call_method("LlmLayer", (client,), Some(&options))
    }
}

// The Python subclasses keep HTTP, clock and third-party model adapters in
// their instance dictionaries. A fresh client lookup per page rechecks trust.
#[pyclass(frozen, subclass, module = "_cleaner_core")]
struct ModelEngines {
    client: Mutex<Option<Py<PyAny>>>,
}

#[pymethods]
impl ModelEngines {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self {
            client: Mutex::new(None),
        }
    }

    fn status<'py>(slf: &Bound<'py, Self>) -> PyResult<Dict<'py>> {
        let py = slf.py();
        crate::models::model_status(
            py,
            slf.getattr("models_dir")?.extract()?,
            &py.import("cleaner.models")?.getattr("SPECS")?,
            slf.getattr("key")?.is_truthy()?,
        )
    }

    #[pyo3(signature=(settings=None))]
    fn client<'py>(slf: &Bound<'py, Self>, settings: Option<Obj<'py>>) -> PyResult<Obj<'py>> {
        let py = slf.py();
        local_client(slf, &settings.unwrap_or_else(|| py.None().into_bound(py)))
    }

    fn _page<'py>(slf: &Bound<'py, Self>, image: &Obj<'py>, mime: &str) -> PyResult<Obj<'py>> {
        slf.call_method0("client")?
            .call_method1("ocr_page", (image, mime))
    }

    fn extractor<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        slf.py().import("cleaner.engines")?.call_method1(
            "Extractor",
            (
                slf.getattr("_documents")?,
                slf.getattr("_page")?,
                slf.getattr("max_text_chars")?,
                slf.getattr("max_file_mb")?,
            ),
        )
    }

    fn ner<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        slf.getattr("_ner")?.call_method0("layer")
    }

    fn llm<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        local_layer(slf, false)
    }

    fn risk<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        local_layer(slf, true)
    }
}

#[pyclass(subclass, module = "_cleaner_core")]
struct LocalGateway;

#[pymethods]
impl LocalGateway {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self
    }

    #[getter]
    fn _base(slf: &Bound<'_, Self>) -> PyResult<String> {
        let url = slf.getattr("config")?.getattr("base_url")?;
        Ok(url.extract::<&str>()?.trim_end_matches('/').to_owned())
    }

    #[getter]
    fn ocr_url(slf: &Bound<'_, Self>) -> PyResult<String> {
        Ok(local_ocr_url(&Self::_base(slf)?))
    }

    #[pyo3(signature=(messages,*,max_tokens,json_schema=None))]
    fn complete<'py>(
        slf: &Bound<'py, Self>,
        messages: &Obj<'py>,
        max_tokens: &Obj<'py>,
        json_schema: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        let py = slf.py();
        local_chat(
            slf,
            messages,
            max_tokens,
            &json_schema.unwrap_or_else(|| py.None().into_bound(py)),
            true,
        )
    }

    #[pyo3(signature=(messages,*,max_tokens))]
    fn answer<'py>(
        slf: &Bound<'py, Self>,
        messages: &Obj<'py>,
        max_tokens: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let py = slf.py();
        local_chat(slf, messages, max_tokens, &py.None().into_bound(py), false)
    }

    fn ocr_page<'py>(slf: &Bound<'py, Self>, image: &[u8], mime: &str) -> PyResult<Obj<'py>> {
        local_ocr(slf, image, mime)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ModelEngines>()?;
    m.add_class::<LocalGateway>()?;
    export!(
        m,
        local_request,
        local_ocr_request,
        local_status,
        local_stream_status,
        local_reply,
        local_chat,
        local_ocr,
        local_ocr_url,
        local_client,
        local_layer
    );
    Ok(())
}
