//! Atomic identity and session changes. The caller has already checked
//! permissions and verified the password or Studio issuer/subject.
use super::*;

#[pyfunction]
pub(super) fn user<'py>(row: &Obj<'py>) -> PyResult<Obj<'py>> {
    Ok(Bound::new(
        row.py(),
        records::User {
            id: row.get_item("id")?.extract()?,
            login: row.get_item("login")?.extract()?,
            password_hash: row.get_item("password_hash")?.extract()?,
            role: row.get_item("role")?.extract()?,
            disabled: row.get_item("disabled")?.is_truthy()?,
            auth_source: row.get_item("auth_source")?.extract()?,
        },
    )?
    .into_any())
}

#[pyfunction]
pub(super) fn users<'py>(repo: &Obj<'py>) -> PyResult<Vec<Obj<'py>>> {
    let rows = repo.call_method1("_all", ("SELECT * FROM users ORDER BY login",))?;
    rows.try_iter()?.map(|row| user(&row?)).collect()
}

#[pyfunction]
pub(super) fn sessions<'py>(repo: &Obj<'py>, id: &str) -> PyResult<Vec<Obj<'py>>> {
    let rows = repo.call_method1(
        "_all",
        (
            "SELECT * FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC, created_at DESC",
            id,
        ),
    )?;
    rows.try_iter()?.map(|row| session(&row?)).collect()
}

#[pyfunction]
pub(super) fn studio_access<'py>(repo: &Obj<'py>, issuer: &str) -> PyResult<Vec<Obj<'py>>> {
    let rows = repo.call_method1(
        "_all",
        (
            "SELECT a.subject, a.user_id, a.enabled, COALESCE(u.disabled, 0) FROM studio_access a \
        LEFT JOIN users u ON u.id = a.user_id WHERE a.issuer = ? ORDER BY a.subject",
            issuer,
        ),
    )?;
    rows.try_iter()?
        .map(|row| {
            let row = row?;
            Ok(Bound::new(
                repo.py(),
                records::StudioAccess {
                    subject: row.get_item(0)?.extract()?,
                    user_id: row.get_item(1)?.extract()?,
                    enabled: row.get_item(2)?.is_truthy()?,
                    user_disabled: row.get_item(3)?.is_truthy()?,
                },
            )?
            .into_any())
        })
        .collect()
}

fn login_exists(conn: &Obj<'_>, login: &Obj<'_>) -> PyResult<bool> {
    let wanted = login.call_method0("lower")?;
    for row in query(conn, "SELECT login FROM users", ())?.try_iter()? {
        if row?
            .get_item(0)?
            .call_method0("strip")?
            .call_method0("lower")?
            .eq(&wanted)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
pub(super) fn create_local_user<'py>(
    repo: &Obj<'py>,
    login: &Obj<'py>,
    hash: &str,
    role: &str,
) -> PyResult<Obj<'py>> {
    let conn = repo.getattr("conn")?;
    transaction(&conn)?;
    if login_exists(&conn, login)? {
        return Err(PyValueError::new_err("Такой логин уже есть"));
    }
    repo.call_method1("create_user", (login, hash, role))
}

#[pyfunction]
pub(super) fn set_password(
    conn: &Obj<'_>,
    id: &str,
    hash: &str,
    expected: Option<&str>,
    session: Option<&str>,
) -> PyResult<bool> {
    transaction(conn)?;
    let changed = match (expected, session) {
        (None, None) => run(
            conn,
            "UPDATE users SET password_hash = ? WHERE id = ? AND auth_source = 'local'",
            (hash, id),
        )?,
        (Some(old), Some(token)) => run(
            conn,
            "UPDATE users SET password_hash = ? WHERE id = ? AND auth_source = 'local' \
            AND disabled = 0 AND password_hash = ? AND EXISTS (SELECT 1 FROM sessions WHERE token_hash = ? AND user_id = users.id)",
            (hash, id, old, token),
        )?,
        _ => {
            return Err(PyValueError::new_err(
                "expected_hash и session_hash указываются вместе",
            ));
        }
    };
    if changed == 1 {
        run(conn, "DELETE FROM sessions WHERE user_id = ?", (id,))?;
    }
    Ok(changed == 1)
}

#[pyfunction]
pub(super) fn set_role(conn: &Obj<'_>, id: &str, role: &str) -> PyResult<bool> {
    Ok(run(
        conn,
        "UPDATE users SET role = ? WHERE id = ? AND (? = 'admin' OR role != 'admin' OR disabled = 1 \
        OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?))",
        (role, id, role, id),
    )? == 1)
}

#[pyfunction]
pub(super) fn set_disabled(conn: &Obj<'_>, id: &str, disabled: bool) -> PyResult<bool> {
    transaction(conn)?;
    let changed = run(
        conn,
        "UPDATE users SET disabled = ? WHERE id = ? AND (? = 0 OR role != 'admin' OR disabled = 1 \
        OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?))",
        (disabled, id, disabled, id),
    )? == 1;
    if changed && disabled {
        run(conn, "DELETE FROM sessions WHERE user_id = ?", (id,))?;
    }
    Ok(changed)
}

#[pyfunction]
pub(super) fn create_session(
    conn: &Obj<'_>,
    token: &str,
    id: &str,
    csrf: &str,
    hash: &str,
    now: &str,
) -> PyResult<bool> {
    Ok(run(
        conn,
        "INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen_at) SELECT ?, ?, ?, ?, ? \
        WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND password_hash = ? AND disabled = 0 AND auth_source = 'local')",
        (token, id, csrf, now, now, id, hash),
    )? == 1)
}

#[pyfunction]
pub(super) fn session<'py>(row: &Obj<'py>) -> PyResult<Obj<'py>> {
    Ok(Bound::new(
        row.py(),
        records::Session {
            token_hash: row.get_item("token_hash")?.extract()?,
            user_id: row.get_item("user_id")?.extract()?,
            csrf: row.get_item("csrf")?.extract()?,
            last_seen_at: row.get_item("last_seen_at")?.extract()?,
            created_at: row.get_item("created_at")?.extract()?,
        },
    )?
    .into_any())
}

#[pyfunction]
pub(super) fn set_studio_access(
    conn: &Obj<'_>,
    issuer: &str,
    subject: &str,
    enabled: bool,
) -> PyResult<bool> {
    transaction(conn)?;
    let changed = run(
        conn,
        "UPDATE studio_access SET enabled = ? WHERE issuer = ? AND subject = ?",
        (enabled, issuer, subject),
    )? != 0;
    if changed && !enabled {
        run(
            conn,
            "DELETE FROM sessions WHERE token_hash IN (SELECT token_hash FROM studio_sessions WHERE issuer = ? AND subject = ?)",
            (issuer, subject),
        )?;
    }
    Ok(changed)
}

#[pyfunction]
pub(super) fn consume_studio_flow(
    conn: &Obj<'_>,
    hash: &str,
    expires: &str,
    now: &str,
) -> PyResult<bool> {
    transaction(conn)?;
    run(
        conn,
        "DELETE FROM studio_completed_flows WHERE expires_at <= ?",
        (now,),
    )?;
    Ok(run(
        conn,
        "INSERT OR IGNORE INTO studio_completed_flows(state_hash, expires_at) SELECT ?, ? WHERE ? > ?",
        (hash, expires, expires, now),
    )? == 1)
}

#[pyfunction]
pub(super) fn studio_user<'py>(
    repo: &Obj<'py>,
    issuer: &str,
    subject: &str,
    login: &Obj<'py>,
) -> PyResult<Option<Obj<'py>>> {
    let py = repo.py();
    let conn = repo.getattr("conn")?;
    transaction(&conn)?;
    let row = one(
        &conn,
        "SELECT a.user_id, a.enabled, u.disabled, u.auth_source FROM studio_access a \
        LEFT JOIN users u ON u.id = a.user_id WHERE a.issuer = ? AND a.subject = ?",
        (issuer, subject),
    )?;
    if !row.is_none() {
        if !row.get_item("enabled")?.is_truthy()? {
            return Ok(None);
        }
        let id = row.get_item("user_id")?;
        if !id.is_none() {
            let allowed = !row.get_item("disabled")?.is_truthy()?
                && row.get_item("auth_source")?.eq("studio")?;
            return Ok(allowed.then_some(id));
        }
    }
    let login = if !login.is_truthy()? || login_exists(&conn, &login.call_method0("strip")?)? {
        let random: String = py
            .import("uuid")?
            .call_method0("uuid4")?
            .getattr("hex")?
            .extract()?;
        PyString::new(py, &format!("studio-{random}")).into_any()
    } else {
        login.clone()
    };
    let kwargs = PyDict::new(py);
    kwargs.set_item("auth_source", "studio")?;
    let id = repo.call_method("create_user", (login, "", "user"), Some(&kwargs))?;
    run(
        &conn,
        "INSERT INTO studio_access (issuer, subject, user_id) VALUES (?, ?, ?) \
        ON CONFLICT (issuer, subject) DO UPDATE SET user_id = excluded.user_id",
        (issuer, subject, &id),
    )?;
    Ok(Some(id))
}

#[pyfunction]
pub(super) fn create_studio_session<'py>(
    repo: &Obj<'py>,
    issuer: &str,
    subject: &str,
    login: &Obj<'py>,
    token: &str,
    csrf: &str,
    access_token: &str,
) -> PyResult<Option<Obj<'py>>> {
    let Some(id) = studio_user(repo, issuer, subject, login)? else {
        return Ok(None);
    };
    let conn = repo.getattr("conn")?;
    let now = repo.call_method0("_now")?;
    run(
        &conn,
        "INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
        (token, &id, csrf, &now, &now),
    )?;
    let global = repo.getattr("global_key")?;
    let data = seal(
        repo.py(),
        global.cast::<PyBytes>()?.as_bytes(),
        access_token.as_bytes(),
        &format!("studio_sessions.access_token:{token}"),
    )?;
    run(
        &conn,
        "INSERT INTO studio_sessions VALUES (?, ?, ?, ?, ?)",
        (token, issuer, subject, data, now),
    )?;
    Ok(Some(id))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        user,
        users,
        sessions,
        studio_access,
        create_local_user,
        set_password,
        set_role,
        set_disabled,
        create_session,
        session,
        set_studio_access,
        consume_studio_flow,
        studio_user,
        create_studio_session
    );
    Ok(())
}
