//! Public chat operations. Admission is bound to the operation, before
//! mutation, including when a caller passes chat_id or data by keyword.
use super::{
    Dict, List, Obj, delivery, dispatch, gold, input, jobs, manual, rules, view, with_current_view,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyFrozenSet, PyTuple},
};

// The Python subclass owns the injected adapters, locks and caches. No
// PyRef is held over a callback that can re-enter this service.
#[pyclass(subclass, module = "_cleaner_core")]
pub(super) struct ChatOperations;

pub(crate) fn admit<'py, T>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    kind: &str,
    upload: usize,
    supplied: Option<Obj<'py>>,
    run: impl FnOnce() -> PyResult<T>,
) -> PyResult<T> {
    let budget = service.getattr("budget")?;
    if budget.is_none() {
        return run();
    }
    let py = service.py();
    let local = service.getattr("_admission")?;
    let previous = py
        .import("builtins")?
        .call_method1("getattr", (&local, "current", py.None()))?;
    let reservation = match supplied {
        Some(ticket) => ticket,
        None => {
            // Original and working copy at four bytes per character,
            // plus two copies of the upload while the document is parsed.
            let chars = service.getattr("max_text_chars")?.extract::<usize>()?;
            let bytes = upload
                .saturating_mul(2)
                .saturating_add(chars.saturating_mul(8));
            budget.call_method1("reserve", (user, bytes))?
        }
    };
    local.setattr("current", (&reservation, user, chat, kind))?;
    let result = run();
    let restored = local.setattr("current", previous);
    reservation.call_method0("release_unused")?;
    restored?;
    result
}

fn exclusions<'py>(py: Python<'py>, exclude: Option<Obj<'py>>) -> PyResult<Obj<'py>> {
    match exclude {
        Some(ids) => Ok(ids),
        None => Ok(PyFrozenSet::empty(py)?.into_any()),
    }
}

fn submit_input(service: &Obj<'_>, chat: &str, item: &str, user: &str) -> PyResult<()> {
    service.call_method1(
        "_submit",
        (
            service.getattr("submit")?,
            service.getattr("process")?,
            chat,
            item,
            user,
        ),
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn edit<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    action: &str,
    args: impl FnOnce() -> PyResult<Bound<'py, PyTuple>>,
    version: Option<Obj<'py>>,
    dry: bool,
    summary: bool,
    reservation: Option<Obj<'py>>,
) -> PyResult<Option<Obj<'py>>> {
    admit(service, chat, user, "rule", 0, reservation, || {
        let version = version.unwrap_or_else(|| service.py().None().into_bound(service.py()));
        rules::run_edit(
            service,
            chat,
            user,
            action,
            &args()?,
            &version,
            dry,
            "",
            summary,
        )
    })
}

#[pymethods]
#[allow(clippy::too_many_arguments)]
impl ChatOperations {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self
    }

    #[pyo3(signature=(submit, r#fn, *args))]
    fn _submit<'py>(
        slf: &Bound<'py, Self>,
        submit: &Obj<'py>,
        r#fn: &Obj<'py>,
        args: &Bound<'py, PyTuple>,
    ) -> PyResult<()> {
        let py = slf.py();
        let current = py.import("builtins")?.call_method1(
            "getattr",
            (slf.getattr("_admission")?, "current", py.None()),
        )?;
        if !current.is_none()
            && let Ok(pool) = submit.getattr("__self__")
            && pool.hasattr("submit_reserved")?
        {
            return jobs::submit_reserved(slf, &pool, r#fn, args, &current);
        }
        let call = PyTuple::new(
            py,
            std::iter::once(r#fn.clone())
                .chain(args.iter())
                .collect::<Vec<_>>(),
        )?;
        submit.call1(call)?;
        Ok(())
    }

    fn _check_length(slf: &Bound<'_, Self>, text: &Obj<'_>) -> PyResult<()> {
        let limit: usize = slf.getattr("max_text_chars")?.extract()?;
        if text.len()? > limit {
            return Err(PyErr::from_value(
                slf.py()
                    .import("cleaner.service")?
                    .call_method1("TextTooLong", (format!("текст длиннее {limit} знаков"),))?,
            ));
        }
        Ok(())
    }

    fn require_no_transfer(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<()> {
        if !slf
            .getattr("repo")?
            .call_method1("manual_transfer", (chat_id,))?
            .is_none()
        {
            return Err(PyErr::from_value(
                slf.py().import("cleaner.service")?.call_method1(
                    "ManualTransferPending",
                    ("Сначала восстановите ответ или отмените перенос",),
                )?,
            ));
        }
        Ok(())
    }

    fn layers<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Dict<'py>> {
        input::chat_layers(&slf.getattr("repo")?, chat_id)
    }

    fn _enabled<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Dict<'py>> {
        if slf.getattr("engines")?.is_none() {
            return Ok(fields!(slf.py(), "ner" => false, "llm" => false));
        }
        Self::layers(slf, chat_id)
    }

    fn set_layer(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        user_id: &str,
        layer: &str,
        enabled: bool,
    ) -> PyResult<()> {
        let names = slf.py().import("cleaner.service")?.getattr("LAYERS")?;
        input::chat_set_layer(
            &slf.getattr("repo")?,
            chat_id,
            user_id,
            layer,
            enabled,
            &names,
        )
    }

    fn _live_layers<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
    ) -> PyResult<(Obj<'py>, Vec<String>)> {
        let classes = slf.py().import("cleaner.service")?;
        input::chat_live_layers(
            &slf.getattr("engines")?,
            &Self::_enabled(slf, chat_id)?,
            classes.getattr("LAYERS")?.extract()?,
            &classes.getattr("Layers")?,
        )
    }

    #[pyo3(signature=(chat_id, user_id, text, source="paste", *, strict_config=false, validate=None, reservation=None))]
    fn add_input<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        text: &Obj<'py>,
        source: &str,
        strict_config: bool,
        validate: Option<&Obj<'py>>,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        admit(slf, chat_id, user_id, "text", 0, reservation, || {
            jobs::add_text(slf, chat_id, user_id, text, source, strict_config, validate)
        })
    }

    #[pyo3(signature=(chat_id, user_id, item_id, text, digest, *, raw_digest=None, revision="", limit_chat=false, reservation=None))]
    fn replace_manual_text<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &str,
        text: &Obj<'py>,
        digest: &str,
        raw_digest: Option<&str>,
        revision: &str,
        limit_chat: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<()> {
        admit(slf, chat_id, user_id, "text", 0, reservation, || {
            let text = text.call_method1("replace", ("\r\n", "\n"))?;
            Self::_check_length(slf, &text)?;
            let changed = with_current_view(slf, chat_id, Some(item_id), |view| {
                manual::manual_revision(
                    slf,
                    chat_id,
                    item_id,
                    view.getattr("items")?.cast()?,
                    &text,
                    digest,
                    raw_digest,
                    revision,
                    limit_chat,
                )
            })?;
            if changed {
                submit_input(slf, chat_id, item_id, user_id)?;
            }
            Ok(())
        })
    }

    #[pyo3(signature=(chat_id, user_id, filename, data, ocr_all=false, *, strict_config=false, batch="", position=0, encoding="", csv_raw=false, reservation=None))]
    fn add_file<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        filename: &str,
        data: &Obj<'py>,
        ocr_all: bool,
        strict_config: bool,
        batch: &str,
        position: usize,
        encoding: &str,
        csv_raw: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        admit(
            slf,
            chat_id,
            user_id,
            "file",
            data.len()?,
            reservation,
            || {
                jobs::add_file(
                    slf,
                    chat_id,
                    user_id,
                    filename,
                    data,
                    ocr_all,
                    strict_config,
                    batch.into(),
                    position,
                    encoding,
                    csv_raw,
                )
            },
        )
    }

    #[pyo3(signature=(chat_id, item_id, user_id, data=None, filename="", ocr_all=false, encoding=""))]
    fn process<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item_id: &str,
        user_id: &str,
        data: Option<&Obj<'py>>,
        filename: &str,
        ocr_all: bool,
        encoding: &str,
    ) -> PyResult<()> {
        jobs::process_input(
            slf, chat_id, item_id, user_id, data, filename, ocr_all, encoding,
        )
    }

    #[pyo3(signature=(chat_id, user_id, item_id, *, reservation=None))]
    fn retry<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &str,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<()> {
        admit(slf, chat_id, user_id, "text", 0, reservation, || {
            input::chat_retry_input(&slf.getattr("repo")?, chat_id, item_id)?;
            submit_input(slf, chat_id, item_id, user_id)
        })
    }

    #[pyo3(signature=(chat_id, user_id, item_id, *, reservation=None))]
    fn resume_previous<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &str,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<()> {
        admit(slf, chat_id, user_id, "text", 0, reservation, || {
            jobs::resume_input(slf, chat_id, user_id, item_id)
        })
    }

    #[pyo3(signature=(chat_id, user_id, item_id, *, reservation=None))]
    fn check_risk<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &str,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<()> {
        admit(slf, chat_id, user_id, "risk", 0, reservation, || {
            let idle = slf.py().import("cleaner.service")?.getattr("_RISK_IDLE")?;
            let job = input::chat_queue_risk(slf, chat_id, item_id, &idle)?;
            slf.call_method1(
                "_submit",
                (
                    slf.getattr("submit")?,
                    slf.getattr("run_risk")?,
                    chat_id,
                    item_id,
                    user_id,
                    job,
                ),
            )?;
            Ok(())
        })
    }

    fn run_risk(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        user_id: &str,
        job: &str,
    ) -> PyResult<()> {
        jobs::run_risk(slf, chat_id, item_id, user_id, job)
    }

    fn mark_reviewed(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &str,
        digest: &str,
    ) -> PyResult<()> {
        input::chat_mark_reviewed(&slf.getattr("repo")?, chat_id, user_id, item_id, digest)
    }

    fn manual_snapshot(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        receipt: &str,
    ) -> PyResult<(String, usize)> {
        let (turn, count, _) = manual::manual_snapshot(&slf.getattr("repo")?, chat_id, receipt)?;
        Ok((turn, count))
    }

    fn remember_card(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        digest: &str,
    ) -> PyResult<String> {
        with_current_view(slf, chat_id, Some(item_id), |view| {
            manual::remember_card(
                &slf.getattr("repo")?,
                chat_id,
                view.getattr("items")?.cast()?,
                digest,
            )
        })
    }

    fn remember_manual_request(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        receipt: &str,
    ) -> PyResult<()> {
        manual::remember_manual(slf, chat_id, receipt)
    }

    #[pyo3(signature=(chat_id, user_id, text, manual_receipt="", *, remembered_receipt="", reservation=None))]
    fn add_answer<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        text: &Obj<'py>,
        manual_receipt: &str,
        remembered_receipt: &str,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        let strict = !manual_receipt.is_empty();
        let receipt = if strict {
            manual_receipt
        } else {
            remembered_receipt
        };
        admit(slf, chat_id, user_id, "restore", 0, reservation, || {
            manual::add_manual_answer(slf, chat_id, user_id, text, false, None, receipt, strict)
        })
    }

    #[pyo3(signature=(chat_id, user_id, transfer_id, text, *, reservation=None))]
    fn restore_transfer<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        transfer_id: Option<&str>,
        text: &Obj<'py>,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        admit(slf, chat_id, user_id, "restore", 0, reservation, || {
            manual::add_manual_answer(slf, chat_id, user_id, text, true, transfer_id, "", false)
        })
    }

    #[pyo3(signature=(chat_id, item_id=None))]
    fn view<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item_id: Option<&str>,
    ) -> PyResult<Obj<'py>> {
        view::chat_view(slf, chat_id, item_id)
    }

    fn _connection<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<(Obj<'py>, Obj<'py>)> {
        delivery::chat_connection(&slf.getattr("repo")?, chat_id)
    }

    fn set_provider(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        provider_id: Option<&str>,
        model: &str,
    ) -> PyResult<()> {
        delivery::chat_set_provider(&slf.getattr("repo")?, chat_id, provider_id, model)
    }

    #[pyo3(signature=(chat_id, state, items, settings, provider, model, exclude=None))]
    fn _build<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        state: &Obj<'py>,
        items: &List<'py>,
        settings: &Obj<'py>,
        provider: &Obj<'py>,
        model: &str,
        exclude: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        delivery::chat_preview(
            slf,
            chat_id,
            state,
            items,
            settings,
            provider,
            model,
            &exclusions(slf.py(), exclude)?,
        )
    }

    #[pyo3(signature=(chat_id, exclude=None))]
    fn outgoing<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        exclude: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        let repo = slf.getattr("repo")?;
        let (provider, model) = Self::_connection(slf, chat_id)?;
        let state = repo.call_method1("load_state", (chat_id,))?.get_item(0)?;
        let items = repo.call_method1("items", (chat_id,))?;
        Self::_build(
            slf,
            chat_id,
            &state,
            items.cast()?,
            &repo.call_method0("settings")?,
            &provider,
            model.extract()?,
            exclude,
        )
    }

    #[pyo3(signature=(chat_id, exclude=None))]
    fn manual<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        exclude: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        manual::manual_request(slf, chat_id, &exclusions(slf.py(), exclude)?)
    }

    fn request_changes<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        preview: &Obj<'py>,
    ) -> PyResult<Option<List<'py>>> {
        super::preview_changes(&slf.getattr("repo")?, chat_id, preview)
    }

    fn _require_active_sender(slf: &Bound<'_, Self>, user_id: &str) -> PyResult<()> {
        delivery::active_sender(slf, user_id, None)?;
        Ok(())
    }

    #[pyo3(signature=(chat_id, user_id, digest, exclude=None, *, reservation=None))]
    fn send<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        digest: &str,
        exclude: Option<Obj<'py>>,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        admit(slf, chat_id, user_id, "send", 0, reservation, || {
            dispatch::send_chat(
                slf,
                chat_id,
                user_id,
                digest,
                &exclusions(slf.py(), exclude)?,
            )
        })
    }

    #[pyo3(signature=(chat_id, item_id, user_id, context, connection, in_request, get_local_client=None, sent=None, validate_cloud=None, elements=None))]
    fn run_send<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item_id: &str,
        user_id: &str,
        context: &Obj<'py>,
        connection: &Obj<'py>,
        in_request: usize,
        get_local_client: Option<&Obj<'py>>,
        sent: Option<&Dict<'py>>,
        validate_cloud: Option<&Obj<'py>>,
        elements: Option<&Obj<'py>>,
    ) -> PyResult<()> {
        dispatch::run_send(
            slf,
            chat_id,
            item_id,
            user_id,
            context,
            connection,
            in_request,
            get_local_client,
            sent,
            validate_cloud,
            elements,
        )
    }

    fn stop(slf: &Bound<'_, Self>, chat_id: &str, item_id: &str) -> PyResult<()> {
        dispatch::stop_answer(slf, chat_id, item_id)
    }

    #[pyo3(signature=(chat_id, answers=None))]
    fn stop_chat(slf: &Bound<'_, Self>, chat_id: &str, answers: Option<&Obj<'_>>) -> PyResult<()> {
        dispatch::stop_chat(slf, chat_id, answers)
    }

    #[pyo3(signature=(chat_id, user_id, via=None, gold=true, *, shown=None, cleanup_digest=None))]
    fn delete_chat(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        user_id: &str,
        via: Option<&str>,
        gold: bool,
        shown: Option<&str>,
        cleanup_digest: Option<&str>,
    ) -> PyResult<()> {
        dispatch::delete_chat(slf, chat_id, user_id, via, gold, shown, cleanup_digest)
    }

    fn check_provider(slf: &Bound<'_, Self>, provider: &Obj<'_>, model: &str) -> PyResult<String> {
        let py = slf.py();
        let module = py.import("cleaner.service")?;
        let context = module.call_method1("probe_context", (provider.getattr("id")?, model))?;
        let link = module.call_method1("link", (provider,))?;
        let stream = slf.call_method1("cloud_send", (context, link, py.None(), py.None()))?;
        // Drain the stream but never buffer more than the displayed reply.
        let mut reply = String::new();
        let mut remaining = 500;
        for chunk in stream.try_iter()? {
            let chunk = chunk?;
            for ch in chunk.extract::<&str>()?.chars().take(remaining) {
                reply.push(ch);
                remaining -= 1;
            }
        }
        Ok(reply)
    }

    #[staticmethod]
    #[pyo3(signature=(state, settings, items, *, seqs=None, require_question=true))]
    fn _local_messages<'py>(
        state: &Obj<'py>,
        settings: &Obj<'py>,
        items: &List<'py>,
        seqs: Option<&List<'py>>,
        require_question: bool,
    ) -> PyResult<List<'py>> {
        let py = state.py();
        let restore = py
            .import("cleaner.service")?
            .call_method1("restore_answers", (state, settings))?;
        match super::local_messages(items, require_question, &restore, seqs)? {
            Some(messages) => Ok(messages),
            None => super::refused(
                py,
                "Последним в чате должен быть вопрос: вставьте текст",
                "conflict",
            ),
        }
    }

    fn local_selection<'py>(
        slf: &Bound<'py, Self>,
        target: &Obj<'py>,
        view: &Obj<'py>,
    ) -> PyResult<(String, List<'py>)> {
        delivery::local_selection(slf, target, view)
    }

    #[pyo3(signature=(chat_id, user_id, shown=None, *, confirm_originals=false, reservation=None))]
    fn ask_local<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        shown: Option<&str>,
        confirm_originals: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        admit(slf, chat_id, user_id, "local", 0, reservation, || {
            dispatch::ask_local(slf, chat_id, user_id, shown, confirm_originals)
        })
    }

    fn run_local(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        user_id: &str,
        messages: &Obj<'_>,
        target: &Obj<'_>,
    ) -> PyResult<()> {
        dispatch::run_local(slf, chat_id, item_id, user_id, messages, target)
    }

    #[pyo3(signature=(chat_id, user_id, *, reservation=None))]
    fn refresh<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<()> {
        edit(
            slf,
            chat_id,
            user_id,
            "refresh",
            || Ok(PyTuple::empty(slf.py())),
            None,
            false,
            false,
            reservation,
        )?;
        Ok(())
    }

    #[pyo3(signature=(chat_id, user_id, version=None, dry=false, *, reservation=None))]
    fn undo<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        version: Option<Obj<'py>>,
        dry: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        admit(slf, chat_id, user_id, "rule", 0, reservation, || {
            let version = version.unwrap_or_else(|| slf.py().None().into_bound(slf.py()));
            rules::undo_edit(slf, chat_id, user_id, &version, dry)
        })
    }

    #[pyo3(signature=(chat_id, user_id, item_id, value, type_, version=None, dry=false, *, summary=false, reservation=None))]
    fn mask_value<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &Obj<'py>,
        value: &Obj<'py>,
        type_: &Obj<'py>,
        version: Option<Obj<'py>>,
        dry: bool,
        summary: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Option<Obj<'py>>> {
        edit(
            slf,
            chat_id,
            user_id,
            "mask",
            || (item_id, value, type_).into_pyobject(slf.py()),
            version,
            dry,
            summary,
            reservation,
        )
    }

    #[pyo3(signature=(chat_id, user_id, values, version=None, dry=false, *, summary=false, reservation=None))]
    fn unmask<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        values: &Obj<'py>,
        version: Option<Obj<'py>>,
        dry: bool,
        summary: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Option<Obj<'py>>> {
        edit(
            slf,
            chat_id,
            user_id,
            "unmask",
            || {
                Ok(slf
                    .py()
                    .get_type::<PyTuple>()
                    .call1((values,))?
                    .cast_into()?)
            },
            version,
            dry,
            summary,
            reservation,
        )
    }

    #[pyo3(signature=(chat_id, user_id, entity_id, type_, version=None, dry=false, *, reservation=None))]
    fn retype<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        entity_id: &Obj<'py>,
        type_: &Obj<'py>,
        version: Option<Obj<'py>>,
        dry: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Option<Obj<'py>>> {
        edit(
            slf,
            chat_id,
            user_id,
            "retype",
            || (entity_id, type_).into_pyobject(slf.py()),
            version,
            dry,
            false,
            reservation,
        )
    }

    #[pyo3(signature=(chat_id, user_id, item_id, selected, value, version=None, dry=false, *, reservation=None))]
    fn split_person<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &Obj<'py>,
        selected: &Obj<'py>,
        value: &Obj<'py>,
        version: Option<Obj<'py>>,
        dry: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Option<Obj<'py>>> {
        edit(
            slf,
            chat_id,
            user_id,
            "split",
            || (item_id, selected, value).into_pyobject(slf.py()),
            version,
            dry,
            false,
            reservation,
        )
    }

    #[pyo3(signature=(chat_id, user_id, keep_id, drop_id, version=None, dry=false, *, reservation=None))]
    fn merge<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        keep_id: &Obj<'py>,
        drop_id: &Obj<'py>,
        version: Option<Obj<'py>>,
        dry: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Option<Obj<'py>>> {
        edit(
            slf,
            chat_id,
            user_id,
            "merge",
            || (keep_id, drop_id).into_pyobject(slf.py()),
            version,
            dry,
            false,
            reservation,
        )
    }

    #[pyo3(signature=(chat_id, user_id, entity_id, value, version=None, dry=false, *, reservation=None))]
    fn set_restore_value<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        entity_id: &Obj<'py>,
        value: &Obj<'py>,
        version: Option<Obj<'py>>,
        dry: bool,
        reservation: Option<Obj<'py>>,
    ) -> PyResult<Option<Obj<'py>>> {
        edit(
            slf,
            chat_id,
            user_id,
            "restore_value",
            || (entity_id, value).into_pyobject(slf.py()),
            version,
            dry,
            false,
            reservation,
        )
    }

    #[staticmethod]
    fn gold_digest(item: &Obj<'_>, state: &Obj<'_>, revision: &str) -> PyResult<String> {
        gold::chat_gold_digest(item, state, revision)
    }

    fn gold_defaults<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item: &Obj<'py>,
    ) -> PyResult<(Dict<'py>, Dict<'py>)> {
        gold::chat_gold_defaults(&slf.getattr("repo")?, chat_id, item)
    }

    #[pyo3(signature=(chat_id, user_id, item_id, *, scenario=None, checks=None, purpose="", source=None, secret_contexts=None, shown=None))]
    fn save_gold<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        user_id: &str,
        item_id: &str,
        scenario: Option<Obj<'py>>,
        checks: Option<Obj<'py>>,
        purpose: &str,
        source: Option<Obj<'py>>,
        secret_contexts: Option<&Dict<'py>>,
        shown: Option<&str>,
    ) -> PyResult<Obj<'py>> {
        gold::chat_save_gold(
            &slf.getattr("repo")?,
            chat_id,
            user_id,
            item_id,
            scenario,
            checks,
            purpose,
            source,
            secret_contexts,
            shown,
        )
    }
}
