//! OpenAI event routing. Text restorers are owned by the active response,
//! including its accumulated budget and per-choice link context.
use super::restoration::{AgentStream, TextPart};
use super::tools::AgentCalls;
use super::*;
use pyo3::types::{PyFrozenSet, PySet};

#[pyclass(extends=AgentStream, module="_cleaner_core")]
struct ChatStream {
    #[pyo3(get, set)]
    hold: Py<PyAny>,
    #[pyo3(get, set)]
    tool_names: Py<PyAny>,
    #[pyo3(get)]
    choices: Py<PyDict>,
    #[pyo3(get, set)]
    expected_choices: Py<PyAny>,
    #[pyo3(get)]
    _finished_choices: Py<PySet>,
    #[pyo3(get, set)]
    _head: Py<PyDict>,
}

#[pymethods]
impl ChatStream {
    #[new]
    fn new(py: Python<'_>, state: Py<PyAny>, settings: Py<PyAny>) -> PyResult<(Self, AgentStream)> {
        let stream = Self {
            hold: PyFrozenSet::empty(py)?.into_any().unbind(),
            tool_names: PyFrozenSet::empty(py)?.into_any().unbind(),
            choices: PyDict::new(py).unbind(),
            expected_choices: 1_usize.into_pyobject(py)?.into_any().unbind(),
            _finished_choices: PySet::empty(py)?.unbind(),
            _head: PyDict::new(py).unbind(),
        };
        Ok((stream, AgentStream::new(py, state, settings)?))
    }

    fn finished(slf: &Bound<'_, Self>, event: &Obj<'_>) -> PyResult<bool> {
        Protocol::Chat.finished(slf.as_any(), event)
    }

    fn all_choices(slf: &Bound<'_, Self>) -> PyResult<bool> {
        frames::all_choices(slf.as_any())
    }

    fn feed<'py>(slf: &Bound<'py, Self>, event: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
        agent_chat_feed(slf.as_any(), event)
    }

    fn finish<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyList>> {
        agent_chat_finish(slf.as_any(), true)
    }

    fn cut<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyList>> {
        agent_chat_finish(slf.as_any(), false)
    }

    fn complete<'py>(slf: &Bound<'py, Self>, body: &Dict<'py>) -> PyResult<Dict<'py>> {
        agent_chat_complete(slf.as_any(), body)
    }
}

#[pyclass(extends=AgentStream, module="_cleaner_core", get_all)]
struct ResponsesStream {
    texts: Py<PyDict>,
    items: Py<PyDict>,
    inputs: Py<PyDict>,
    restored_inputs: Py<PyDict>,
    item_keys: Py<PyDict>,
    item_ids: Py<PyDict>,
}

#[pymethods]
impl ResponsesStream {
    #[new]
    fn new(py: Python<'_>, state: Py<PyAny>, settings: Py<PyAny>) -> PyResult<(Self, AgentStream)> {
        let stream = Self {
            texts: PyDict::new(py).unbind(),
            items: PyDict::new(py).unbind(),
            inputs: PyDict::new(py).unbind(),
            restored_inputs: PyDict::new(py).unbind(),
            item_keys: PyDict::new(py).unbind(),
            item_ids: PyDict::new(py).unbind(),
        };
        Ok((stream, AgentStream::new(py, state, settings)?))
    }

    #[staticmethod]
    fn finished(event: &Obj<'_>) -> PyResult<bool> {
        Protocol::Responses.finished(event, event)
    }

    fn feed<'py>(slf: &Bound<'py, Self>, event: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
        agent_responses_feed(slf.as_any(), event)
    }

    fn cut<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyList>> {
        agent_responses_cut(slf.as_any())
    }

    fn complete<'py>(slf: &Bound<'py, Self>, body: &Dict<'py>) -> PyResult<Dict<'py>> {
        agent_responses_complete(slf.as_any(), body)
    }
}

fn changed<'py>(row: &Dict<'py>, key: &str, value: &Obj<'py>) -> PyResult<Dict<'py>> {
    let result = row.copy()?;
    result.set_item(key, value)?;
    Ok(result)
}

fn pop<'py>(row: &Dict<'py>, key: &str) -> PyResult<Obj<'py>> {
    let value = field(row, key)?;
    if row.contains(key)? {
        row.del_item(key)?
    }
    Ok(value)
}

fn chat_part<'py>(owner: &Obj<'py>, index: &Obj<'py>, delta: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = owner.py();
    let out = owner.getattr("_head")?.cast::<PyDict>()?.copy()?;
    let choice = record!(py,"index"=>index,"delta"=>delta,"finish_reason"=>py.None());
    out.set_item("choices", PyList::new(py, [choice])?)?;
    Ok(out)
}

#[pyclass(module = "_cleaner_core")]
struct Choice {
    text: TextPart,
    calls: AgentCalls,
}

fn chat_slot<'py>(owner: &Obj<'py>, index: &Obj<'py>) -> PyResult<Bound<'py, Choice>> {
    let choices = owner.getattr("choices")?.cast_into::<PyDict>()?;
    if let Some(slot) = choices.get_item(index)? {
        return Ok(slot.cast_into()?);
    }
    let slot = Bound::new(
        owner.py(),
        Choice {
            text: TextPart::new(owner)?,
            calls: AgentCalls::default(),
        },
    )?;
    choices.set_item(index, &slot)?;
    Ok(slot)
}

#[pyfunction(name = "agent_chat_close")]
fn chat_close<'py>(
    owner: &Obj<'py>,
    slot: &mut Choice,
    complete: bool,
) -> PyResult<Bound<'py, PyList>> {
    let py = owner.py();
    let pairs = owner.getattr("pairs")?.cast_into::<PyList>()?;
    let calls = slot.calls.close(
        &owner.getattr("_restore_exact")?,
        owner.getattr("hold")?.extract()?,
        owner.getattr("tool_names")?.extract()?,
        complete,
        &pairs,
    )?;
    if !slot.text.raw.is_empty() {
        let wrap = |value: &str| block("text", &text(py, value));
        pairs.append((wrap(&slot.text.shown)?, wrap(&slot.text.raw)?))?;
        slot.text.shown = String::new();
        slot.text.raw = String::new();
    }
    Ok(calls)
}

#[pyfunction]
fn agent_chat_finish<'py>(owner: &Obj<'py>, complete: bool) -> PyResult<Bound<'py, PyList>> {
    let py = owner.py();
    let out = PyList::empty(py);
    let choices = owner.getattr("choices")?.cast_into::<PyDict>()?;
    for (index, slot) in choices.iter() {
        let mut slot = slot.cast::<Choice>()?.try_borrow_mut()?;
        let rest = slot.text.restore(owner, None)?;
        if !rest.is_empty() {
            out.append(chat_part(owner, &index, &record!(py,"content"=>rest))?)?;
        }
        let calls = if complete {
            chat_close(owner, &mut slot, false)?
        } else {
            slot.calls.cut(py)?
        };
        if !calls.is_empty() {
            out.append(chat_part(owner, &index, &record!(py,"tool_calls"=>calls))?)?;
        }
    }
    choices.clear();
    Ok(out)
}

#[pyfunction]
fn agent_chat_feed<'py>(owner: &Obj<'py>, event: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
    let py = event.py();
    let error = field(event, "error")?;
    if !error.is_none() || label(&tag(event)?)? == "error" {
        let out = agent_chat_finish(owner, false)?;
        if error.is_instance_of::<PyDict>() {
            out.append(event)?
        } else {
            out.append(record!(py,"error"=>record!(py,"message"=>"Cleaner: провайдер прервал поток","type"=>"server_error","code"=>"server_error")))?
        }
        return Ok(out);
    }
    let choices = field(event, "choices")?
        .cast_into::<PyList>()
        .map_err(|_| invalid("choices"))?;
    if choices.is_empty() {
        return PyList::new(py, [event]);
    }
    owner.setattr("_head", without(event, &["choices", "usage"])?)?;
    let before = PyList::empty(py);
    let kept = PyList::empty(py);
    let finished = owner.getattr("_finished_choices")?;
    let usage = field(event, "usage")?.is_truthy()?;
    for row in choices.iter() {
        let choice = row.cast::<PyDict>().map_err(|_| invalid("choice"))?;
        let initial = field(choice, "delta")?;
        let end = field(choice, "finish_reason")?.is_truthy()?;
        if usage && !initial.is_truthy()? && !end {
            continue;
        }
        let index = choice
            .get_item("index")?
            .unwrap_or_else(|| 0_usize.into_pyobject(py).unwrap().into_any());
        if !index.is_exact_instance_of::<PyInt>() || index.lt(0)? || finished.contains(&index)? {
            return Err(invalid("choice index"));
        }
        let delta = if initial.is_none() {
            PyDict::new(py)
        } else {
            initial
                .cast::<PyDict>()
                .map_err(|_| invalid("delta"))?
                .copy()?
        };
        let slot = chat_slot(owner, &index)?;
        let mut slot = slot.try_borrow_mut()?;
        let content = pop(&delta, "content")?;
        if !content.is_none() && !content.is_instance_of::<PyString>() {
            return Err(invalid("content"));
        }
        let heads = slot.calls.heads(
            &pop(&delta, "tool_calls")?,
            &owner.getattr("tool_names")?,
            &owner.getattr("hold")?,
        )?;
        let mut shown = if content.is_truthy()? {
            slot.text.restore(owner, Some(content.extract()?))?
        } else {
            String::new()
        };
        if end {
            if index.lt(owner.getattr("expected_choices")?)? {
                finished.call_method1("add", (&index,))?;
            }
            let emit = |key: &str, value: &Obj<'py>| -> PyResult<()> {
                if value.is_truthy()? {
                    before.append(chat_part(owner, &index, &record!(py,key=>value))?)?;
                }
                Ok(())
            };
            emit("tool_calls", &heads)?;
            shown.push_str(&slot.text.restore(owner, None)?);
            if !shown.is_empty() {
                emit("content", &text(py, &shown))?;
            }
            emit("tool_calls", chat_close(owner, &mut slot, false)?.as_any())?;
        } else {
            if !shown.is_empty() {
                delta.set_item("content", shown)?;
            }
            if heads.is_truthy()? {
                delta.set_item("tool_calls", heads)?
            }
        }
        if end || !delta.is_empty() {
            kept.append(changed(choice, "delta", &delta)?)?
        }
    }
    if !kept.is_empty() || usage {
        before.append(changed(event, "choices", &kept)?)?
    }
    Ok(before)
}

fn item_key<'py>(owner: &Obj<'py>, id: &Obj<'py>, index: &Obj<'py>) -> PyResult<Obj<'py>> {
    tools::agent_item_key(
        owner.getattr("item_keys")?.cast()?,
        owner.getattr("item_ids")?.cast()?,
        id,
        index,
    )
}

#[pyclass(module = "_cleaner_core")]
struct Part {
    text: TextPart,
    output_index: Py<PyAny>,
    done: bool,
}

fn response_slot<'py>(
    owner: &Obj<'py>,
    event: &Obj<'py>,
) -> PyResult<(Obj<'py>, Bound<'py, Part>)> {
    let index = field(event, "output_index")?;
    let item = item_key(owner, &field(event, "item_id")?, &index)?;
    let part = event.call_method1("get", ("content_index", 0))?;
    let key = (item, part).into_pyobject(owner.py())?.into_any();
    let texts = owner.getattr("texts")?.cast_into::<PyDict>()?;
    if let Some(slot) = texts.get_item(&key)? {
        return Ok((key, slot.cast_into()?));
    }
    let slot = Bound::new(
        owner.py(),
        Part {
            text: TextPart::new(owner)?,
            output_index: index.unbind(),
            done: false,
        },
    )?;
    texts.set_item(&key, &slot)?;
    Ok((key, slot))
}

fn tool_input<'py>(
    owner: &Obj<'py>,
    key: &Obj<'py>,
    name: &str,
    raw: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    // A provider can repeat the same arguments in a delta, item and whole
    // response. Charge the exact-restoration budget once per item/field.
    let slot = (key.get_item(0)?, key.get_item(1)?, name).into_pyobject(owner.py())?;
    tools::agent_tool_input(
        owner.getattr("restored_inputs")?.cast()?,
        &slot,
        name,
        raw.extract()?,
        &owner.getattr("_restore_exact")?,
    )
}

fn input<'py>(owner: &Obj<'py>, key: &Obj<'py>, part: &Obj<'py>) -> PyResult<()> {
    let inputs = owner.getattr("inputs")?;
    let parts = inputs.call_method1("setdefault", (key, PyList::empty(owner.py())))?;
    parts.call_method1("append", (part,))?;
    Ok(())
}

fn response_delta<'py>(
    owner: &Obj<'py>,
    out: &Bound<'py, PyList>,
    key: &Obj<'py>,
    part: &mut Part,
    chunk: Option<&str>,
) -> PyResult<()> {
    part.done |= chunk.is_none();
    let value = part.text.restore(owner, chunk)?;
    if value.is_empty() {
        return Ok(());
    }
    let id = owner
        .getattr("item_ids")?
        .call_method1("get", (key.get_item(0)?,))?;
    out.append(
        record!(owner.py(),"type"=>"response.output_text.delta","item_id"=>id,
        "output_index"=>&part.output_index,"content_index"=>key.get_item(1)?,"delta"=>value),
    )
}

// A provider may skip deltas and send only the final text. Repeated done,
// output_item and response events must agree with the text already delivered.
fn whole<'py>(
    owner: &Obj<'py>,
    out: &Bound<'py, PyList>,
    event: &Obj<'py>,
    value: &Obj<'py>,
) -> PyResult<Bound<'py, Part>> {
    let (key, part) = response_slot(owner, event)?;
    let mut slot = part.try_borrow_mut()?;
    let source = value
        .extract::<&str>()
        .map_err(|_| invalid("invalid output text"))?;
    let tail = source
        .strip_prefix(slot.text.raw.as_str())
        .ok_or_else(|| invalid("conflicting final text"))?;
    if !tail.is_empty() {
        if slot.done {
            return Err(invalid("conflicting final text"));
        }
        response_delta(owner, out, &key, &mut slot, Some(tail))?;
    }
    if !slot.done {
        response_delta(owner, out, &key, &mut slot, None)?;
    }
    drop(slot);
    Ok(part)
}

fn content<'py>(item: &Obj<'py>) -> PyResult<Bound<'py, PyList>> {
    let parts = field(item, "content")?
        .cast_into::<PyList>()
        .map_err(|_| invalid("output content"))?;
    for part in parts.iter() {
        if !part.is_instance_of::<PyDict>()
            || (label(&tag(&part)?)? == "output_text"
                && !field(&part, "text")?.is_instance_of::<PyString>())
        {
            return Err(invalid("output content part"));
        }
    }
    Ok(parts)
}

fn complete_texts<'py>(
    owner: &Obj<'py>,
    out: &Bound<'py, PyList>,
    item: &Obj<'py>,
    index: &Obj<'py>,
) -> PyResult<()> {
    if label(&tag(item)?)? == "message" {
        for (i, part) in content(item)?.iter().enumerate() {
            if label(&tag(&part)?)? == "output_text" {
                let event = record!(owner.py(),"item_id"=>field(item,"id")?,"output_index"=>index,"content_index"=>i);
                whole(owner, out, &event, &field(&part, "text")?)?;
            }
        }
    }
    Ok(())
}

fn close_texts<'py>(
    owner: &Obj<'py>,
    out: &Bound<'py, PyList>,
    target: Option<(&Obj<'py>, &Obj<'py>)>,
) -> PyResult<()> {
    let texts = owner.getattr("texts")?.cast_into::<PyDict>()?;
    for (key, part) in texts.iter() {
        let mut slot = part.cast::<Part>()?.try_borrow_mut()?;
        if slot.done {
            continue;
        }
        if let Some((id, index)) = target.filter(|(id, index)| !id.is_none() || !index.is_none()) {
            let current = item_key(owner, id, index)?;
            if !key.get_item(0)?.eq(current)? {
                continue;
            }
        }
        response_delta(owner, out, &key, &mut slot, None)?;
    }
    Ok(())
}

#[pyfunction]
fn agent_responses_close<'py>(
    owner: &Obj<'py>,
    item_id: &Obj<'py>,
    output_index: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let out = PyList::empty(owner.py());
    close_texts(owner, &out, Some((item_id, output_index)))?;
    Ok(out)
}

#[pyfunction]
fn agent_responses_cut<'py>(owner: &Obj<'py>) -> PyResult<Bound<'py, PyList>> {
    let out = PyList::empty(owner.py());
    close_texts(owner, &out, None)?;
    for name in ["texts", "inputs", "restored_inputs"] {
        owner.getattr(name)?.cast::<PyDict>()?.clear();
    }
    Ok(out)
}

#[pyfunction]
fn agent_responses_feed<'py>(owner: &Obj<'py>, event: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
    let py = owner.py();
    let name = event_name(event)?;
    let id = field(event, "item_id")?;
    let index = field(event, "output_index")?;
    let key = item_key(owner, &id, &index)?;
    let out = PyList::empty(py);
    match name.as_str() {
        "response.output_text.delta" => {
            let (key, part) = response_slot(owner, event)?;
            let value = field(event, "delta")?;
            if !value.is_instance_of::<PyString>() {
                return Err(invalid("output delta"));
            }
            let mut slot = part.try_borrow_mut()?;
            response_delta(owner, &out, &key, &mut slot, Some(value.extract()?))?;
        }
        "response.output_text.done" | "response.content_part.done" => {
            let nested = name == "response.content_part.done";
            let part = field(event, "part")?;
            if nested && label(&tag(&part)?)? != "output_text" {
                out.append(event)?;
                return Ok(out);
            }
            let target = if nested {
                part.cast::<PyDict>()?
            } else {
                event
            };
            let completed = whole(owner, &out, event, &field(target, "text")?)?;
            let shown = text(py, &completed.try_borrow()?.text.shown);
            let result = changed(target, "text", &shown)?;
            out.append(if nested {
                changed(event, "part", &result)?
            } else {
                result
            })?;
        }
        "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
            let value = field(event, "delta")?;
            if !value.is_instance_of::<PyString>() {
                return Err(invalid("tool delta"));
            }
            input(owner, &key, &value)?;
        }
        "response.function_call_arguments.done" | "response.custom_tool_call_input.done" => {
            let custom = name == "response.custom_tool_call_input.done";
            let field_name = if custom { "input" } else { "arguments" };
            let mut raw = field(event, field_name)?;
            if !raw.is_instance_of::<PyString>() {
                let fragments = owner
                    .getattr("inputs")?
                    .call_method1("get", (&key, PyList::empty(py)))?;
                raw = text(py, "").call_method1("join", (fragments,))?;
            }
            let restored = tool_input(owner, &key, field_name, &raw)?;
            if custom {
                out.append(record!(py,"type"=>"response.custom_tool_call_input.delta","item_id"=>id,"output_index"=>index,"delta"=>&restored))?;
            }
            out.append(changed(event, field_name, &restored)?)?;
        }
        "response.output_item.added" => {
            let item = field(event, "item")?;
            for field_name in ["arguments", "input"] {
                let value = field(&item, field_name)?;
                if value.is_instance_of::<PyString>() && value.is_truthy()? {
                    let k = item_key(owner, &field(&item, "id")?, &index)?;
                    input(owner, &k, &value)?;
                    let start = changed(item.cast()?, field_name, &text(py, ""))?;
                    out.append(changed(event, "item", &start)?)?;
                    return Ok(out);
                }
            }
            out.append(event)?;
        }
        "response.output_item.done" => {
            let item = field(event, "item")?;
            if !item.is_instance_of::<PyDict>() {
                return Err(invalid("output item"));
            }
            complete_texts(owner, &out, &item, &index)?;
            close_texts(owner, &out, Some((&field(&item, "id")?, &index)))?;
            let restored = agent_response_item(owner, item.cast()?, &index)?;
            out.append(changed(event, "item", &restored)?)?;
        }
        "response.completed" | "response.incomplete" => {
            let response = field(event, "response")?;
            if let Ok(d) = response.cast::<PyDict>() {
                if let Some(output) = d.get_item("output")? {
                    let items = output
                        .cast::<PyList>()
                        .map_err(|_| invalid("response output"))?;
                    if !items.iter().all(|item| item.is_instance_of::<PyDict>()) {
                        return Err(invalid("response output"));
                    }
                    for (i, item) in items.iter().enumerate() {
                        complete_texts(owner, &out, &item, i.into_pyobject(py)?.as_any())?;
                    }
                    close_texts(owner, &out, None)?;
                    let restored = PyList::empty(py);
                    for (i, item) in items.iter().enumerate() {
                        restored.append(agent_response_item(
                            owner,
                            item.cast()?,
                            i.into_pyobject(py)?.as_any(),
                        )?)?;
                    }
                    let data = changed(d, "output", &restored)?;
                    out.append(changed(event, "response", &data)?)?;
                    return Ok(out);
                }
                close_texts(owner, &out, None)?;
            }
            out.append(event)?;
        }
        "error" | "response.failed" => {
            out.call_method1("extend", (agent_responses_cut(owner)?,))?;
            out.append(event)?;
        }
        _ => out.append(event)?,
    }
    Ok(out)
}

#[pyfunction]
fn agent_chat_complete<'py>(owner: &Obj<'py>, body: &Dict<'py>) -> PyResult<Dict<'py>> {
    let py = owner.py();
    let rows = field(body, "choices")?
        .cast_into::<PyList>()
        .map_err(|_| invalid("choices"))?;
    if rows.is_empty() || field(body, "error")?.is_truthy()? {
        return Err(invalid("choices"));
    }
    if !owner.getattr("expected_choices")?.eq(rows.len())? {
        return Err(invalid("choice count"));
    }
    let mut seen = vec![false; rows.len()];
    for (i, row) in rows.iter().enumerate() {
        if !row.is_instance_of::<PyDict>() {
            return Err(invalid("choice count"));
        }
        let index = if let Some(idx) = member(&row, "index")? {
            idx.extract::<usize>()
                .map_err(|_| invalid("choice count"))?
        } else {
            i
        };
        if index >= seen.len() || seen[index] {
            return Err(invalid("choice count"));
        }
        seen[index] = true;
    }
    let choices = PyList::empty(py);
    let pairs = owner.getattr("pairs")?.cast_into::<PyList>()?;
    for choice in rows.iter() {
        let message = field(&choice, "message")?
            .cast_into::<PyDict>()
            .map_err(|_| invalid("message"))?
            .copy()?;
        let value = field(&message, "content")?;
        let calls = field(&message, "tool_calls")?;
        if value.is_none() {
            if !calls.is_truthy()? && !field(&message, "refusal")?.is_instance_of::<PyString>() {
                return Err(invalid("content missing"));
            }
        } else {
            if !value.is_instance_of::<PyString>() {
                return Err(invalid("content"));
            }
            let shown = owner.call_method1("_restore_text", (&value,))?;
            message.set_item("content", &shown)?;
            pairs.append((block("text", &shown)?, block("text", &value)?))?;
        }
        if let Ok(parts) = calls.cast::<PyList>() {
            let mut active = super::tools::AgentCalls::default();
            active.complete(&calls)?;
            let result = active.close(
                &owner.getattr("_restore_exact")?,
                owner.getattr("hold")?.extract()?,
                owner.getattr("tool_names")?.extract()?,
                true,
                &pairs,
            )?;
            let restored = parts.get_slice(0, parts.len());
            for entry in result.iter() {
                let i = entry.get_item("index")?.extract::<usize>()?;
                let call = parts.get_item(i)?;
                let args = entry.get_item("function")?.get_item("arguments")?;
                let function = changed(call.get_item("function")?.cast()?, "arguments", &args)?;
                restored.set_item(i, changed(call.cast()?, "function", &function)?)?;
            }
            message.set_item("tool_calls", restored)?;
        }
        choices.append(changed(choice.cast()?, "message", &message)?)?;
    }
    changed(body, "choices", &choices)
}

fn message_result<'py>(
    owner: &Obj<'py>,
    item: &Dict<'py>,
    key: &Obj<'py>,
    pairs: &Bound<'py, PyList>,
) -> PyResult<Dict<'py>> {
    let py = owner.py();
    let parts = content(item)?;
    let texts = owner.getattr("texts")?;
    let result = PyList::empty(py);
    for (i, part) in parts.iter().enumerate() {
        if label(&tag(&part)?)? != "output_text" {
            result.append(part)?;
            continue;
        }
        let streamed = texts.call_method1("get", ((key, i),))?;
        let value = if streamed.is_none() {
            owner.call_method1("_restore_text", (part.get_item("text")?,))?
        } else {
            text(py, &streamed.cast::<Part>()?.try_borrow()?.text.shown)
        };
        let d = part.cast::<PyDict>()?;
        let local = changed(d, "text", &value)?;
        result.append(&local)?;
        pairs.append((local.copy()?, d.copy()?))?;
    }
    changed(item, "content", &result)
}

fn response_pair<'py>(
    pairs: &Bound<'py, PyList>,
    item: &Dict<'py>,
    local: &Dict<'py>,
) -> PyResult<()> {
    let restored = without(local, &["id", "status"])?;
    if let Some(args) = member(&restored, "arguments")? {
        restored.set_item("arguments", walk::parsed(args)?)?;
    }
    pairs.append((restored, without(item, &["id", "status"])?))
}

#[pyfunction]
fn agent_response_item<'py>(
    owner: &Obj<'py>,
    item: &Dict<'py>,
    index: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let id = field(item, "id")?;
    let key = item_key(owner, &id, index)?;
    let kind = tag(item)?;
    let kind = kind
        .extract::<&str>()
        .map_err(|_| invalid("output item type"))?;
    let items = owner.getattr("items")?.cast_into::<PyDict>()?;
    let cached = items.get_item(&key)?;
    let pairs = owner.getattr("pairs")?.cast_into::<PyList>()?;
    let restored = if matches!(kind, "function_call" | "custom_tool_call") {
        let name = if kind == "function_call" {
            "arguments"
        } else {
            "input"
        };
        let raw = field(item, name)?;
        if !raw.is_instance_of::<PyString>() {
            return Err(invalid("tool input"));
        }
        let data = tool_input(owner, &key, name, &raw)?;
        // A repeated event still has to agree with the first raw call.
        if let Some(previous) = cached {
            return Ok(previous);
        }
        let local = changed(item, name, &data)?;
        let add = if name == "arguments" {
            let parsed = super::walk::parsed(raw)?;
            parsed.is_instance_of::<PyDict>() || parsed.is_instance_of::<PyList>()
        } else {
            true
        };
        if add {
            response_pair(&pairs, item, &local)?;
        }
        local.into_any()
    } else if let Some(previous) = cached {
        return Ok(previous);
    } else if kind == "message" {
        message_result(owner, item, &key, &pairs)?.into_any()
    } else if kind == "local_shell_call" && item.contains("action")? {
        let action = owner.call_method1("_restore_exact", (field(item, "action")?,))?;
        let local = changed(item, "action", &action)?;
        response_pair(&pairs, item, &local)?;
        local.into_any()
    } else {
        if super::walk::opaque(kind) {
            let local = if field(item, "content")?.is_none() {
                without(item, &["content"])?
            } else {
                item.copy()?.into_any()
            };
            pairs.append((local, item.copy()?))?;
        }
        item.clone().into_any()
    };
    if !id.is_none() || !index.is_none() {
        items.set_item(key, &restored)?
    }
    Ok(restored)
}

#[pyfunction]
fn agent_responses_complete<'py>(owner: &Obj<'py>, body: &Dict<'py>) -> PyResult<Dict<'py>> {
    let parts = field(body, "output")?
        .cast_into::<PyList>()
        .map_err(|_| invalid("output"))?;
    if parts.is_empty() || !parts.iter().all(|v| v.is_instance_of::<PyDict>()) {
        return Err(invalid("output"));
    }
    let output = PyList::empty(body.py());
    for (i, item) in parts.iter().enumerate() {
        output.append(agent_response_item(
            owner,
            item.cast()?,
            i.into_pyobject(body.py())?.as_any(),
        )?)?;
    }
    changed(body, "output", &output)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ChatStream>()?;
    m.add_class::<ResponsesStream>()?;
    export!(
        m,
        agent_chat_feed,
        chat_close,
        agent_responses_close,
        agent_chat_finish,
        agent_responses_feed,
        agent_responses_cut,
        agent_chat_complete,
        agent_responses_complete,
        agent_response_item
    );
    Ok(())
}
