//! Studio token envelopes, PKCE, key selection and identity checks. The
//! application performs TLS and verifies issuer, audience and the RS256
//! signature with PyJWT before any claims are trusted. Time is injected.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use pyo3::exceptions::{PyKeyError, PyOSError, PyTypeError};
use sha2::{Digest, Sha256};

#[pyfunction]
fn oidc_authorization<'py>(
    py: Python<'py>,
    client: &str,
    redirect: &str,
    state: &str,
    nonce: &str,
    verifier: &[u8],
) -> PyResult<Obj<'py>> {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    Ok(
        record!(py, "response_type" => "code", "scope" => "openid", "client_id" => client,
        "redirect_uri" => redirect, "state" => state, "nonce" => nonce,
        "code_challenge" => challenge, "code_challenge_method" => "S256"),
    )
}

#[pyfunction]
fn oidc_https(value: &str, path: &str, parts: &Obj<'_>, parsed_host: &str) -> PyResult<bool> {
    Ok(!parsed_host.is_empty()
        && parts.getattr("hostname")?.is_truthy()?
        && parts.getattr("scheme")?.eq("https")?
        && parts.getattr("path")?.eq(path)?
        && !parts.getattr("port")?.eq(0)?
        && parts.getattr("username")?.is_none()
        && !parts.getattr("query")?.is_truthy()?
        && !parts.getattr("fragment")?.is_truthy()?
        && !value
            .chars()
            .any(|c| crate::text::space(c) || matches!(c, '\\' | '?' | '#' | ';' | ',')))
}

fn matches(value: &Obj<'_>, pattern: &Obj<'_>) -> PyResult<bool> {
    Ok(value.is_instance_of::<PyString>()
        && pattern.call_method1("fullmatch", (value,))?.is_truthy()?)
}

#[pyfunction]
fn oidc_tokens<'py>(tokens: &Dict<'py>, pattern: &Obj<'py>) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let access = field(tokens, "access_token")?;
    let token = field(tokens, "id_token")?;
    if !matches(&access, pattern)?
        || !token.is_instance_of::<PyString>()
        || !label(&field(tokens, "token_type")?)?.eq_ignore_ascii_case("bearer")
    {
        return Err(invalid("tokens"));
    }
    Ok((access, token))
}

#[pyfunction]
fn oidc_kid<'py>(header: &Dict<'py>) -> PyResult<Obj<'py>> {
    let kid = field(header, "kid")?;
    if !field(header, "alg")?.eq("RS256")? || label(&kid)?.is_empty() || header.contains("crit")? {
        return Err(invalid("header"));
    }
    Ok(kid)
}

#[pyfunction]
fn oidc_key<'py>(response: &Dict<'py>, kid: &Obj<'py>) -> PyResult<Obj<'py>> {
    let mut found = None;
    for key in rows(&field(response, "keys")?) {
        if field(&key, "kid")?.eq(kid)?
            && field(&key, "kty")?.eq("RSA")?
            && key.call_method1("get", ("use", "sig"))?.eq("sig")?
            && key.call_method1("get", ("alg", "RS256"))?.eq("RS256")?
        {
            if found.is_some() {
                return Err(invalid("ambiguous signing key"));
            }
            found = Some(key);
        }
    }
    found.ok_or_else(|| invalid("missing signing key"))
}

#[pyfunction]
fn oidc_claims(
    claims: &Dict<'_>,
    now: f64,
    nonce: &[u8],
    access: &[u8],
    client: &str,
    compare: &Obj<'_>,
) -> PyResult<()> {
    let timestamp = |key| -> PyResult<i64> {
        let value = field(claims, key)?;
        if !value.is_exact_instance_of::<PyInt>() {
            return Err(invalid("timestamp"));
        }
        value.extract().map_err(|_| invalid("timestamp"))
    };
    let issued = timestamp("iat")?;
    let expires = timestamp("exp")?;
    let echoed = field(claims, "nonce")?;
    let expected = URL_SAFE_NO_PAD.encode(&Sha256::digest(access)[..16]);
    if !now.is_finite()
        || issued >= expires
        || expires > issued.saturating_add(300)
        || issued as f64 > now + 30.0
        || expires as f64 <= now - 30.0
        || !echoed.is_instance_of::<PyString>()
        || !compare
            .call1((echoed.extract::<&str>()?.as_bytes(), nonce))?
            .is_truthy()?
        || !field(claims, "at_hash")?.eq(expected)?
        || !claims.call_method1("get", ("azp", client))?.eq(client)?
        || claims.contains("nbf")?
    {
        return Err(invalid("claims"));
    }
    Ok(())
}

#[pyfunction]
fn oidc_identity<'py>(
    values: &Dict<'py>,
    subject: &Obj<'py>,
    access: Option<&Obj<'py>>,
) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let sub = field(values, "sub")?;
    if !matches(&sub, subject)? {
        return Err(invalid("subject"));
    }
    if let Some(pattern) = access
        && !matches(&field(values, "access_token")?, pattern)?
    {
        return Err(invalid("workspace token"));
    }
    let login = field(
        values,
        if access.is_some() {
            "login"
        } else {
            "preferred_username"
        },
    )?;
    let name = if login.is_instance_of::<PyString>() {
        login
    } else {
        text(values.py(), "")
    };
    Ok((sub, name))
}

fn one_time(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| {
        s.len() == 43
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

#[pyfunction]
fn oidc_workspace(grant: &str) -> bool {
    one_time(grant, "sw1_")
}

#[pyfunction]
fn oidc_manual<'a>(bearer: &'a str, secret: &[u8], prefix: &str) -> Option<&'a str> {
    let (token, proof) = bearer.split_once('.')?;
    if !one_time(token, prefix)
        || proof.len() != 64
        || !proof
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut tag = [0; 32];
    for (i, byte) in tag.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&proof[i * 2..i * 2 + 2], 16).ok()?;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    mac.update(token.as_bytes());
    mac.verify_slice(&tag).ok()?;
    Some(token)
}

fn oidc(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("cleaner.egress.studio_oidc")
}

#[pyfunction]
fn oidc_authorize(
    client: &Obj<'_>,
    state: &str,
    nonce: &str,
    verifier: &Obj<'_>,
) -> PyResult<String> {
    let py = client.py();
    let module = oidc(py)?;
    let params = oidc_authorization(
        py,
        module.getattr("CLIENT_ID")?.extract()?,
        client.getattr("redirect_uri")?.extract()?,
        state,
        nonce,
        verifier.call_method1("encode", ("ascii",))?.extract()?,
    )?;
    let query = module.call_method1("urlencode", (params,))?;
    Ok(format!(
        "{}/oidc/authorize?{query}",
        client.getattr("issuer")?
    ))
}

// Give the workspace endpoint its own budget. No waiting for a slot and no
// network operation if the issuer is already at its limit.
#[pyfunction]
fn oidc_request<'py>(
    client: &Obj<'py>,
    method: &str,
    path: &str,
    options: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    let py = client.py();
    let module = oidc(py)?;
    let slots = module.getattr(if path == "/oidc/workspace-token" {
        "_WORKSPACE_SLOTS"
    } else {
        "_REMOTE_SLOTS"
    })?;
    let unavailable =
        || -> PyResult<_> { Err(PyErr::from_value(module.call_method0("Unavailable")?)) };
    if !slots.call_method1("acquire", (false,))?.is_truthy()? {
        return unavailable();
    }
    let send = || {
        let started = client.call_method0("monotonic")?;
        let url = format!("{}{path}", client.getattr("issuer")?);
        client.call_method1("_http", (method, url, options, started))
    };
    let result = send();
    slots.call_method0("release")?;
    match result {
        Err(error)
            if error.is_instance_of::<PyOSError>(py)
                || error.is_instance_of::<PyValueError>(py)
                || error.is_instance(py, &module.getattr("httpx")?.getattr("HTTPError")?) =>
        {
            unavailable()
        }
        result => result,
    }
}

// PyJWT verifies the signature, audience and issuer. oidc_claims checks the
// time claims against the injected session clock and rejects nbf entirely.
#[pyfunction]
fn oidc_verification<'py>(client: &Obj<'py>, key_bits: usize) -> PyResult<Obj<'py>> {
    let py = client.py();
    let module = oidc(py)?;
    if !matches!(key_bits, 2048 | 3072 | 4096) {
        return Err(PyErr::from_value(module.call_method0("Refused")?));
    }
    let options = record!(py,
        "require" => vec!["exp", "iat", "sub", "nonce", "at_hash"],
        "strict_aud" => true, "verify_exp" => false, "verify_iat" => false, "verify_nbf" => false,
    );
    Ok(
        record!(py, "algorithms" => vec!["RS256"], "audience" => module.getattr("CLIENT_ID")?,
               "issuer" => client.getattr("issuer")?, "options" => options),
    )
}

#[pyfunction]
fn oidc_config<'py>(env: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
    let py = env.py();
    let module = oidc(py)?;
    let read = |key| env.call_method1("get", (module.getattr(key)?, ""));
    let issuer = read("ISSUER_ENV")?.call_method1("rstrip", ("/",))?;
    let redirect = read("REDIRECT_ENV")?;
    let secret = read("SECRET_ENV")?;
    let ca = read("CA_ENV")?;
    if !issuer.is_truthy()? && !redirect.is_truthy()? && !secret.is_truthy()? && !ca.is_truthy()? {
        return Ok(None);
    }
    if !module.call_method1("_https", (&issuer, ""))?.is_truthy()?
        || !module
            .call_method1("_https", (&redirect, module.getattr("CALLBACK_PATH")?))?
            .is_truthy()?
        || !matches(&secret, &module.getattr("TOKEN")?)?
    {
        return Err(PyValueError::new_err(format!(
            "укажите HTTPS-адреса {}, {} и секрет {}",
            module.getattr("ISSUER_ENV")?,
            module.getattr("REDIRECT_ENV")?,
            module.getattr("SECRET_ENV")?
        )));
    }
    Ok(Some(
        (issuer, redirect, secret, ca).into_pyobject(py)?.into_any(),
    ))
}

#[pyfunction]
fn oidc_response<'py>(
    response: &Obj<'py>,
    started: f64,
    monotonic: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = response.py();
    let module = oidc(py)?;
    let unavailable =
        || -> PyResult<Obj<'py>> { Err(PyErr::from_value(module.call_method0("Unavailable")?)) };
    match response.getattr("status_code")?.extract::<u16>()? {
        400 | 401 | 403 => return Err(PyErr::from_value(module.call_method0("Refused")?)),
        200 => {}
        _ => return unavailable(),
    }
    let mut body = Vec::new();
    for chunk in response.call_method0("iter_bytes")?.try_iter()? {
        let chunk = chunk?;
        let chunk = chunk.cast::<PyBytes>()?.as_bytes();
        if chunk.len() > 16_384 - body.len() || monotonic.call0()?.extract::<f64>()? - started > 5.0
        {
            return unavailable();
        }
        body.extend_from_slice(chunk);
    }
    let value = py
        .import("json")?
        .call_method1("loads", (PyBytes::new(py, &body),))?;
    if !value.is_instance_of::<PyDict>() {
        return unavailable();
    }
    Ok(value)
}

fn post<'py>(client: &Obj<'py>, path: &str, body: &Obj<'py>, field: &str) -> PyResult<Dict<'py>> {
    let py = client.py();
    let options = PyDict::new(py);
    options.set_item(
        "auth",
        (
            oidc(py)?.getattr("CLIENT_ID")?,
            client.getattr("client_secret")?,
        ),
    )?;
    options.set_item(field, body)?;
    Ok(client
        .call_method("_request", ("POST", path), Some(&options))?
        .cast_into::<PyDict>()?)
}

#[pyfunction]
fn oidc_exchange<'py>(
    client: &Obj<'py>,
    code: &Obj<'py>,
    verifier: &Obj<'py>,
    nonce: &Obj<'py>,
    now: f64,
) -> PyResult<Obj<'py>> {
    let py = client.py();
    let module = oidc(py)?;
    // Keep conversion inside the refusal boundary, including malformed
    // Unicode in an untrusted callback.
    let request = || {
        exchange(
            client,
            code.extract()?,
            verifier.extract()?,
            nonce.extract()?,
            now,
        )
    };
    match request() {
        Err(error)
            if error.is_instance_of::<PyValueError>(py)
                || error.is_instance_of::<PyTypeError>(py)
                || error.is_instance_of::<PyKeyError>(py)
                || error.is_instance(py, &module.getattr("jwt")?.getattr("PyJWTError")?) =>
        {
            Err(PyErr::from_value(module.call_method0("Refused")?))
        }
        result => result,
    }
}

fn exchange<'py>(
    client: &Obj<'py>,
    code: &str,
    verifier: &str,
    nonce: &str,
    now: f64,
) -> PyResult<Obj<'py>> {
    let py = client.py();
    let module = oidc(py)?;
    let data = record!(py, "code" => code, "grant_type" => "authorization_code", "redirect_uri" => client.getattr("redirect_uri")?,
        "code_verifier" => verifier);
    let tokens = post(client, "/oidc/token", &data, "data")?;
    let (access, token) = oidc_tokens(&tokens, &module.getattr("TOKEN")?)?;
    // An unverified header selects a key only. It cannot change the algorithm,
    // the issuer or the verification options supplied by the adapter.
    let header = module
        .getattr("jwt")?
        .call_method1("get_unverified_header", (&token,))?;
    let kid = oidc_kid(header.cast()?)?;
    let keys = client.call_method1("_request", ("GET", "/oidc/jwks"))?;
    let jwk = oidc_key(keys.cast()?, &kid)?;
    let claims = client
        .call_method1("_verify_id_token", (token, jwk))?
        .cast_into::<PyDict>()?;
    oidc_claims(
        &claims,
        now,
        nonce.as_bytes(),
        access.extract::<&str>()?.as_bytes(),
        module.getattr("CLIENT_ID")?.extract()?,
        &module.getattr("hmac")?.getattr("compare_digest")?,
    )?;
    let (subject, login) = oidc_identity(&claims, &module.getattr("SUBJECT")?, None)?;
    module.call_method1("Identity", (subject, login, access))
}

#[pyfunction]
fn oidc_check(client: &Obj<'_>, subject: &str, token: &str) -> PyResult<()> {
    let py = client.py();
    let options = PyDict::new(py);
    options.set_item(
        "headers",
        record!(py, "Authorization" => format!("Bearer {token}")),
    )?;
    let info = client.call_method("_request", ("GET", "/oidc/userinfo"), Some(&options))?;
    if !field(&info, "sub")?.eq(subject)? {
        return Err(PyErr::from_value(oidc(py)?.call_method0("Refused")?));
    }
    Ok(())
}

#[pyfunction]
fn oidc_redeem<'py>(client: &Obj<'py>, bearer: &Obj<'py>, workspace: bool) -> PyResult<Obj<'py>> {
    let py = client.py();
    let request = || redeem(client, bearer.extract()?, workspace);
    match request() {
        Err(error) if error.is_instance_of::<PyValueError>(py) => {
            Err(PyErr::from_value(oidc(py)?.call_method0("Refused")?))
        }
        result => result,
    }
}

fn redeem<'py>(client: &Obj<'py>, bearer: &str, workspace: bool) -> PyResult<Obj<'py>> {
    let py = client.py();
    let module = oidc(py)?;
    let subject = module.getattr("SUBJECT")?;
    if workspace {
        if !oidc_workspace(bearer) {
            return Err(invalid("workspace grant"));
        }
        let info = post(
            client,
            "/oidc/workspace-token",
            &record!(py, "token" => bearer),
            "json",
        )?;
        let (sub, login) = oidc_identity(&info, &subject, Some(&module.getattr("TOKEN")?))?;
        return module.call_method1("Identity", (sub, login, field(&info, "access_token")?));
    }
    // Verify the one-time token proof locally before opening a connection.
    let secret = client
        .getattr("client_secret")?
        .call_method1("encode", ("ascii",))?;
    let token = oidc_manual(
        bearer,
        secret.extract()?,
        module.getattr("MANUAL_PREFIX")?.extract()?,
    )
    .ok_or_else(|| invalid("manual token"))?;
    let info = post(
        client,
        "/oidc/manual-userinfo",
        &record!(py, "token" => token),
        "json",
    )?;
    Ok(oidc_identity(&info, &subject, None)?
        .into_pyobject(py)?
        .into_any())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        oidc_authorization,
        oidc_authorize,
        oidc_request,
        oidc_verification,
        oidc_https,
        oidc_tokens,
        oidc_kid,
        oidc_key,
        oidc_claims,
        oidc_identity,
        oidc_workspace,
        oidc_manual,
        oidc_config,
        oidc_response,
        oidc_exchange,
        oidc_check,
        oidc_redeem
    );
    Ok(())
}
