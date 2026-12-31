//! Studio token envelopes, PKCE, key selection and identity checks. The
//! application performs TLS and verifies issuer, audience and the RS256
//! signature with PyJWT before passing claims here. Time is injected.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        oidc_authorization,
        oidc_https,
        oidc_tokens,
        oidc_kid,
        oidc_key,
        oidc_claims,
        oidc_identity,
        oidc_workspace,
        oidc_manual
    );
    Ok(())
}
