//! Studio "what was sent" and the sealed receipt. Only known metadata and
//! ledger positions are persisted. Retrieval rechecks the context owner and
//! never falls back to original messages if a ledger block has expired.
use super::access::error;
use super::*;
use pyo3::exceptions::{PyKeyError, PyTypeError};

#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub(super) fn agent_save_receipt(
    repo: &Obj<'_>,
    call: &Obj<'_>,
    proto: &Obj<'_>,
    chat: &str,
    conversation: &str,
    access: &Obj<'_>,
    prepared: Option<&Obj<'_>>,
    elapsed: usize,
    status: usize,
    reason: String,
    request_id: Option<&str>,
) -> PyResult<()> {
    let py = call.py();
    let key = call.getattr("key")?;
    let id = access.getattr("id")?.extract::<String>()?;
    let model = call
        .getattr("body")?
        .call_method1("get", ("model", ""))?
        .str()?
        .extract()?;
    let extra = PyDict::new(py);
    let mut headers = vec![];
    let mut beta = false;
    let summary = if let Some(prepared) = prepared {
        let delivery = prepared.getattr("delivery")?;
        extra.set_item("delivery", &delivery)?;
        for name in ["journal_error", "request_journal_error", "usage"] {
            extra.set_item(name, prepared.getattr(name)?)?;
        }
        if id == "client" && !delivery.eq("not_sent")? {
            extra.set_item("sent", prepared.getattr("sent")?)?;
        }
        let out = prepared.getattr("out")?;
        if !out.is_none() {
            for pair in out.getattr("headers")?.try_iter()? {
                headers.push(pair?.get_item(0)?.extract()?);
            }
            beta = out.getattr("query")?.is_truthy()?;
        }
        let guard = prepared.getattr("guard")?;
        let held = if guard.is_none() {
            0
        } else {
            guard.getattr("held")?.extract()?
        };
        Some((
            prepared.getattr("new")?.extract()?,
            prepared.getattr("repeated")?.cast_into::<PyDict>()?,
            prepared.getattr("withheld")?.cast_into::<PyDict>()?,
            prepared.getattr("blocks")?.cast_into::<PyList>()?,
            held,
            prepared.getattr("unfamiliar")?.cast_into::<PyList>()?,
            prepared.getattr("model_blocks")?.extract()?,
            prepared.getattr("model_fresh")?.extract()?,
        ))
    } else {
        extra.set_item("delivery", "not_sent")?;
        None
    };
    let subscription = access::subscription(label(&key.getattr("upstream")?)?).is_some();
    let details = wire::agent_receipt(
        (proto.getattr("name")?.extract()?, id, model),
        (status, reason, elapsed),
        &key.getattr("layers")?,
        headers,
        beta,
        subscription,
        summary,
    )?;
    extra.update(details.cast::<PyDict>()?.as_mapping())?;
    repo.call_method1("add_agent_receipt", (chat, conversation, extra, request_id))?;
    Ok(())
}

fn gone<T>(py: Python<'_>) -> PyResult<T> {
    error(
        py,
        404,
        "not_found_error",
        "journal_gone",
        "журнал Cleaner удалён за давностью",
    )
}

fn unavailable<T>(py: Python<'_>) -> PyResult<T> {
    error(
        py,
        503,
        "not_found_error",
        "journal_unavailable",
        "квитанция содержит неверную ссылку на блок",
    )
}

fn reconstruct<'py>(repo: &Obj<'py>, chat: &str, receipt: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let outline = field(receipt, "sent")?;
    if field(receipt, "request_journal_error")?.is_truthy()? && !outline.is_none() {
        return error(
            py,
            503,
            "not_found_error",
            "journal_unavailable",
            "квитанция сохранена, но запись блоков не завершилась",
        );
    }
    let sent = outline.is_instance_of::<PyDict>();
    let delivery = receipt.call_method1(
        "get",
        ("delivery", if sent { "responded" } else { "not_sent" }),
    )?;
    if !sent {
        return Ok(
            record!(py, "messages" => PyList::empty(py), "tools" => 0, "counts" => PyDict::new(py), "delivery" => delivery),
        );
    }
    let messages = outline.get_item("messages")?.extract::<Vec<Dict<'_>>>()?;
    let blocks = receipt
        .call_method1("get", ("blocks", PyList::empty(py)))?
        .cast_into::<PyList>()?
        .extract::<Vec<Dict<'_>>>()?;
    let (incoming, outgoing) = crate::api::receipt_indices(&blocks, &messages)?;
    let conversation = receipt.get_item("conversation")?;
    let lookup = |direction: &str, digests: &[String]| -> PyResult<Dict<'py>> {
        Ok(repo
            .call_method1(
                "ledger_get",
                (chat, &conversation, direction, PyList::new(py, digests)?),
            )?
            .cast_into::<PyDict>()?)
    };
    let entries = lookup("in", &incoming)?;
    let counts = crate::web::receipt_counts(incoming, &entries)?;
    let answers = lookup("out", &outgoing)?;
    let loads = py.import("json")?.getattr("loads")?;
    let shown = crate::api::assemble_receipt(py, messages, |number| {
        let Ok(i) = number.extract::<usize>() else {
            return unavailable(py);
        };
        if !number.is_exact_instance_of::<PyInt>() || i >= blocks.len() {
            return unavailable(py);
        }
        let block = &blocks[i];
        let rows = match label(&field(block, "direction")?)? {
            "in" => &entries,
            "out" => &answers,
            _ => return unavailable(py),
        };
        let Some(row) = rows.get_item(block.as_any().get_item("digest")?)? else {
            return gone(py);
        };
        loads.call1((row.getattr("wire")?,))
    })?;
    Ok(
        record!(py, "messages" => shown, "tools" => outline.call_method1("get", ("tools", 0))?,
               "counts" => counts, "delivery" => delivery),
    )
}

#[pyfunction]
pub(crate) fn agent_sent<'py>(
    repo: &Obj<'py>,
    service: &Obj<'py>,
    caller: &Obj<'py>,
    chat: &str,
    request: &str,
) -> PyResult<Option<Obj<'py>>> {
    let py = repo.py();
    let key = caller.getattr("key")?;
    let context = repo.call_method1("chat", (chat,))?;
    if !key.getattr("upstream")?.eq("client")?
        || context.is_none()
        || !context
            .getattr("user_id")?
            .eq(caller.getattr("user")?.getattr("id")?)?
        || !context.getattr("kind")?.eq("client")?
    {
        return error(py, 404, "not_found_error", "chat", "контекст не найден");
    }
    let get = || repo.call_method1("agent_receipt", (chat, request));
    let mut receipt = get()?;
    if receipt.is_none() {
        if service
            .call_method1("receipt_pending", (chat, request, key.getattr("id")?))?
            .is_truthy()?
        {
            return Ok(None);
        }
        // Finalization can commit in between the first read and the lock.
        receipt = get()?;
        if receipt.is_none() {
            return gone(py);
        }
    }
    match reconstruct(repo, chat, &receipt) {
        Ok(body) => Ok(Some(body)),
        Err(err)
            if err.is_instance_of::<PyValueError>(py)
                || err.is_instance_of::<PyTypeError>(py)
                || err.is_instance_of::<PyKeyError>(py) =>
        {
            unavailable(py)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(m, agent_save_receipt, agent_sent);
    Ok(())
}
