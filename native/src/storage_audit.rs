//! Audit writes, indexed filters and paginated export.
use super::*;
use pyo3::IntoPyObjectExt;

pub(super) type Filters = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

#[pyfunction]
pub(super) fn audit_row(
    conn: &Obj<'_>,
    now: &str,
    event: &str,
    user: Option<&str>,
    chat: Option<&str>,
    details: &Obj<'_>,
) -> PyResult<()> {
    run(
        conn,
        "INSERT INTO audit(ts, user_id, chat_id, event, details) VALUES (?, ?, ?, ?, ?)",
        (now, user, chat, event, dumps(details, false)?),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn purge_audit(conn: &Obj<'_>, now: &str, before: &str, days: i64) -> PyResult<()> {
    transaction(conn)?;
    let removed = run(conn, "DELETE FROM audit WHERE ts < ?", (before,))?;
    if removed > 0 {
        let details = PyDict::new(conn.py());
        details.set_item("count", removed)?;
        details.set_item("days", days)?;
        audit_row(conn, now, "audit_purged", None, None, &details)?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn audit_where(
    event: Option<String>,
    user: Option<String>,
    since: Option<String>,
    before: Option<String>,
    kind: Option<String>,
) -> (String, Vec<String>) {
    let mut clause = " WHERE 1 = 1".to_owned();
    let mut args = vec![];
    for (condition, value) in [
        ("event = ?", event),
        ("user_id = ?", user),
        ("ts >= ?", since),
        ("ts < ?", before),
        ("json_extract(details, '$.kind') = ?", kind),
    ] {
        if let Some(value) = value.filter(|s| !s.is_empty()) {
            clause.push_str(" AND ");
            clause.push_str(condition);
            args.push(value);
        }
    }
    (clause, args)
}

pub(super) fn audit_rows<'py>(rows: &Bound<'py, PyList>) -> PyResult<Vec<Obj<'py>>> {
    rows.iter()
        .map(|row| {
            Ok(Bound::new(
                rows.py(),
                records::AuditRow {
                    id: row.get_item(0)?.extract()?,
                    ts: row.get_item(1)?.extract()?,
                    user_id: row.get_item(2)?.extract()?,
                    chat_id: row.get_item(3)?.extract()?,
                    event: row.get_item(4)?.extract()?,
                    details: loads(&row.get_item(5)?)?.cast_into::<PyDict>()?.unbind(),
                },
            )?
            .into_any())
        })
        .collect()
}

fn selection(filters: Filters) -> (String, Vec<String>) {
    let (event, user, since, before, kind) = filters;
    let (clause, args) = audit_where(event, user, since, before, kind);
    (
        format!(
            "SELECT id, ts, user_id, chat_id, event, details FROM audit{clause} ORDER BY ts DESC, id DESC"
        ),
        args,
    )
}

#[pyfunction]
pub(super) fn audit_events<'py>(
    repo: &Obj<'py>,
    filters: Filters,
    limit: Option<i64>,
    offset: i64,
) -> PyResult<Vec<Obj<'py>>> {
    let py = repo.py();
    let (mut sql, values) = selection(filters);
    let mut args = Vec::with_capacity(3 + values.len());
    if limit.is_some() {
        sql.push_str(" LIMIT ? OFFSET ?");
    }
    args.push(sql.into_bound_py_any(py)?);
    for value in values {
        args.push(value.into_bound_py_any(py)?);
    }
    if let Some(size) = limit {
        args.push(size.into_bound_py_any(py)?);
        args.push(offset.into_bound_py_any(py)?);
    }
    let rows = repo
        .call_method1("_all", PyTuple::new(py, args)?)?
        .cast_into::<PyList>()?;
    audit_rows(&rows)
}

pub(super) fn audit_snapshot(conn: &Obj<'_>, snapshot: &Obj<'_>, filters: Filters) -> PyResult<()> {
    let (sql, args) = selection(filters);
    snapshot.call_method1(
        "execute",
        ("CREATE TABLE events (id, ts, user_id, chat_id, event, details)",),
    )?;
    let selected = query(conn, &sql, args)?;
    snapshot.call_method1(
        "executemany",
        ("INSERT INTO events VALUES (?,?,?,?,?,?)", selected),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn audit_sums<'py>(
    conn: &Obj<'py>,
    event: String,
    fields: Vec<String>,
    counters: Vec<String>,
    since: Option<String>,
    before: Option<String>,
) -> PyResult<Vec<Obj<'py>>> {
    let (clause, args) = audit_where(Some(event), None, since, before, None);
    let mut expressions = vec![];
    for field in &fields {
        let field = database::column(field)?;
        expressions.push(format!("json_extract(details, '$.{field}') AS {field}"));
    }
    expressions.push("COUNT(*) AS events".to_owned());
    for name in &counters {
        let name = database::column(name)?;
        expressions.push(format!(
            "SUM(COALESCE(json_extract(details, '$.{name}'), 0)) AS {name}"
        ));
    }
    let indices = (1..=fields.len())
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT {} FROM audit{clause} GROUP BY {indices}",
        expressions.join(", ")
    );
    let dict = conn.py().get_type::<PyDict>();
    query(conn, &sql, args)?
        .try_iter()?
        .map(|row| dict.call1((row?,)))
        .collect()
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        audit_row,
        purge_audit,
        audit_where,
        audit_events,
        audit_sums
    );
    Ok(())
}
