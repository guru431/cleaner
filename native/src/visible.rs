//! Filter invisible or attached content before handing the document to
//! Docling. MIME decoding and Office package access use the existing readers.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::{HashMap, HashSet};

type Obj<'py> = Bound<'py, PyAny>;
type List<'py> = Bound<'py, PyList>;

fn attachment(part: &Obj<'_>) -> PyResult<bool> {
    let disposition = part.call_method0("get_content_disposition")?;
    let content = part.call_method0("get_content_type")?;
    let content = content.extract::<&str>()?;
    Ok(disposition.eq("attachment")?
        || part.call_method0("get_filename")?.is_truthy()?
        || matches!(content, "message/rfc822" | "text/rtf")
        || !matches!(
            part.call_method0("get_content_maintype")?
                .extract::<&str>()?,
            "text" | "multipart"
        )
        || (disposition.eq("inline")? || part.call_method1("get", ("Content-ID",))?.is_truthy()?)
            && !matches!(content, "text/plain" | "text/html"))
}

fn leaves<'py>(part: &Obj<'py>) -> PyResult<Vec<Obj<'py>>> {
    if !part.call_method0("is_multipart")?.is_truthy()? {
        return Ok(vec![part.clone()]);
    }
    let mut body = vec![];
    let alternative = part
        .call_method0("get_content_subtype")?
        .eq("alternative")?;
    for child in part.call_method0("get_payload")?.try_iter()? {
        let group = leaves(&child?)?;
        if alternative {
            body = group;
            for leaf in &body {
                if leaf.call_method0("get_content_type")?.eq("text/plain")? {
                    return Ok(body);
                }
            }
        } else {
            body.extend(group);
        }
    }
    Ok(body)
}

#[pyfunction]
fn visible_mail<'py>(
    message: &Obj<'py>,
    convert: bool,
) -> PyResult<Option<(usize, List<'py>, List<'py>)>> {
    let py = message.py();
    let mut count = 0;
    let mut stack = vec![(message.clone(), 0usize)];
    if attachment(message)? {
        mail::empty(message)?;
        return Ok(Some((1, PyList::empty(py), PyList::empty(py))));
    }
    while let Some((part, depth)) = stack.pop() {
        if depth > 80 {
            return Ok(None);
        }
        if !part.call_method0("is_multipart")?.is_truthy()? {
            continue;
        }
        let children = part.call_method0("get_payload")?;
        let kept = PyList::empty(py);
        for child in children.try_iter()? {
            let child = child?;
            if !attachment(&child)? {
                kept.append(&child)?;
                stack.push((child, depth + 1));
            }
        }
        let removed = children.len()? - kept.len();
        if removed > 0 {
            count += removed;
            if kept.is_empty() {
                mail::empty(&part)?;
            } else {
                part.call_method1("set_payload", (kept,))?;
            }
        }
    }
    // The tree is depth-bounded before traversing alternative parts.
    let body = if convert {
        PyList::new(py, leaves(message)?)?
    } else {
        PyList::empty(py)
    };
    let html = PyList::empty(py);
    if body.len() > 1 {
        for part in &body {
            if part.call_method0("get_content_type")?.eq("text/html")? {
                html.append(part)?;
            }
        }
    }
    Ok(Some((count, body, html)))
}

fn hidden_style(
    styles: &Bound<'_, PyDict>,
    cache: &mut HashMap<Option<String>, Option<bool>>,
    id: &Obj<'_>,
) -> PyResult<Option<bool>> {
    // w:styleId is optional. A missing id can refer to an actual style.
    let key = id.extract::<Option<String>>()?;
    if let Some(value) = cache.get(&key) {
        return Ok(*value);
    }
    let mut seen = HashSet::new();
    let mut style = styles.get_item(id)?;
    let mut value = None;
    while let Some(node) = style {
        if !node.hasattr("font")?
            || !seen.insert(node.getattr("style_id")?.extract::<Option<String>>()?)
        {
            break;
        }
        value = node.getattr("font")?.getattr("hidden")?.extract()?;
        if value.is_some() {
            break;
        }
        style = Some(node.getattr("base_style")?);
    }
    cache.insert(key, value);
    Ok(value)
}

#[pyfunction]
fn visible_runs(
    root: &Obj<'_>,
    styles: &Bound<'_, PyDict>,
    run: &Obj<'_>,
    run_tag: &str,
    para_tag: &str,
    default_id: &Obj<'_>,
    default_hidden: bool,
) -> PyResult<usize> {
    let mut seen = HashMap::new();
    let mut remove = vec![];
    for node in root.call_method1("iter", (run_tag,))?.try_iter()? {
        let node = node?;
        let font = run.call1((&node, root.py().None()))?.getattr("font")?;
        let mut hidden = font.getattr("hidden")?.extract::<Option<bool>>()?;
        if hidden.is_none() {
            hidden = hidden_style(styles, &mut seen, &node.getattr("style")?)?;
        }
        if hidden.is_none()
            && let Some(para) = node
                .call_method1("iterancestors", (para_tag,))?
                .try_iter()?
                .next()
        {
            let id = para?.getattr("style")?;
            hidden = hidden_style(
                styles,
                &mut seen,
                if id.is_truthy()? { &id } else { default_id },
            )?;
        }
        if hidden.unwrap_or(default_hidden) || font.getattr("spec_vanish")?.is_truthy()? {
            remove.push(node);
        }
    }
    let count = remove.len();
    for node in remove {
        node.call_method0("getparent")?
            .call_method1("remove", (node,))?;
    }
    Ok(count)
}

#[pyfunction]
fn visible_word(
    doc: &Obj<'_>,
    run: &Obj<'_>,
    qn: &Obj<'_>,
    notes: &Obj<'_>,
    parse: &Obj<'_>,
    serialize: &Obj<'_>,
    omissions: &Bound<'_, PyDict>,
) -> PyResult<()> {
    let py = doc.py();
    let all = doc.getattr("styles")?;
    let default = all.call_method1("default", (1,))?;
    let id = if default.is_none() {
        py.None().into_bound(py)
    } else {
        default.getattr("style_id")?
    };
    let tag = |name| qn.call1((name,))?.extract::<String>();
    let path = ["w:docDefaults", "w:rPrDefault", "w:rPr", "w:vanish"]
        .into_iter()
        .map(tag)
        .collect::<PyResult<Vec<_>>>()?
        .join("/");
    let mark = all.getattr("element")?.call_method1("find", (path,))?;
    let hidden = !mark.is_none()
        && !matches!(
            mark.call_method1("get", (tag("w:val")?, "1"))?
                .extract::<&str>()?,
            "0" | "false" | "off"
        );
    let styles = PyDict::new(py);
    for style in all.try_iter()? {
        let style = style?;
        if style.hasattr("font")? {
            styles.set_item(style.getattr("style_id")?, style)?;
        }
    }
    let run_tag = tag("w:r")?;
    let paragraph = tag("w:p")?;
    let mut total = 0;
    for part in doc
        .getattr("part")?
        .getattr("package")?
        .getattr("parts")?
        .try_iter()?
    {
        let part = part?;
        let note = notes.contains(part.getattr("content_type")?)?;
        let root = if note {
            parse.call1((part.getattr("blob")?,))?
        } else if part.hasattr("element")? {
            part.getattr("element")?
        } else {
            continue;
        };
        if root.is_none() {
            continue;
        }
        let removed = visible_runs(&root, &styles, run, &run_tag, &paragraph, &id, hidden)?;
        if removed > 0 && note {
            part.setattr("_blob", serialize.call1((root,))?)?;
        }
        total += removed;
    }
    if total > 0 {
        omissions.set_item("runs", total)?;
    }
    Ok(())
}

#[pyfunction]
fn visible_slides(
    deck: &Obj<'_>,
    tags: HashSet<String>,
    group_tag: &str,
    props: &str,
    rel: &str,
    omissions: &Bound<'_, PyDict>,
) -> PyResult<()> {
    let slides = deck.getattr("slides")?;
    let ids = slides.getattr("_sldIdLst")?;
    let entries = ids.try_iter()?.collect::<PyResult<Vec<_>>>()?;
    let pages = slides.try_iter()?.collect::<PyResult<Vec<_>>>()?;
    let mut omitted = vec![];
    let mut shapes = 0;
    for (index, (entry, slide)) in entries.into_iter().zip(pages).enumerate() {
        let show = slide
            .getattr("_element")?
            .call_method1("get", ("show", "1"))?
            .extract::<String>()?;
        if matches!(show.to_ascii_lowercase().as_str(), "0" | "false" | "off") {
            omitted.push(index + 1);
            deck.getattr("part")?
                .call_method1("drop_rel", (entry.call_method1("get", (rel,))?,))?;
            ids.call_method1("remove", (entry,))?;
            continue;
        }
        let mut groups = vec![slide.getattr("shapes")?.getattr("_spTree")?];
        while let Some(group) = groups.pop() {
            let children = group.try_iter()?.collect::<PyResult<Vec<_>>>()?;
            for node in children {
                let tag = node.getattr("tag")?;
                let Ok(tag) = tag.extract::<&str>() else {
                    continue;
                };
                if !tags.contains(tag) {
                    continue;
                }
                let properties = node.call_method1("find", (props,))?;
                if !properties.is_none()
                    && matches!(
                        properties
                            .call_method1("get", ("hidden", "0"))?
                            .extract::<String>()?
                            .to_ascii_lowercase()
                            .as_str(),
                        "1" | "true" | "on"
                    )
                {
                    group.call_method1("remove", (node,))?;
                    shapes += 1;
                } else if tag == group_tag {
                    groups.push(node);
                }
            }
        }
    }
    if !omitted.is_empty() {
        omissions.set_item("slides", omitted)?;
    }
    if shapes > 0 {
        omissions.set_item("shapes", shapes)?;
    }
    Ok(())
}

#[path = "visible_mail.rs"]
mod mail;
pub(crate) use mail::extract_mail;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    mail::register(m)?;
    m.add_function(wrap_pyfunction!(visible_mail, m)?)?;
    m.add_function(wrap_pyfunction!(visible_runs, m)?)?;
    m.add_function(wrap_pyfunction!(visible_word, m)?)?;
    m.add_function(wrap_pyfunction!(visible_slides, m)?)?;
    Ok(())
}
