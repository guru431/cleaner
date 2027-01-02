//! URL and pinning policies. The Python adapter passes values from the actual
//! HTTP client's parser as well as urlsplit, so a parser disagreement cannot
//! silently change which host is pinned.
use super::*;
use crate::{gateway::network, text::space};
use pyo3::exceptions::PyOSError;
use std::net::IpAddr;

fn ip(value: &str) -> Option<IpAddr> {
    if let Some((host, scope)) = value.split_once('%') {
        if scope.is_empty() || scope.contains('%') {
            return None;
        }
        return host.parse().ok().map(IpAddr::V6);
    }
    value.parse().ok()
}

#[pyfunction]
fn local_loopback(host: &str) -> bool {
    host == "localhost" || ip(host).is_some_and(|addr| addr.to_canonical().is_loopback())
}

#[pyfunction]
fn agent_checked_url<'py>(
    url: &str,
    trusted: Option<&Obj<'py>>,
    split: &Obj<'py>,
    http: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    // Validate the port with urlsplit and return the exact object that
    // passed the HTTP transport parser. Pinning never parses it again.
    let parse = || -> PyResult<_> {
        let parts = split.call1((url,))?;
        let parsed = http.call_method1("URL", (url,))?;
        let port = parts.getattr("port")?.extract::<Option<u16>>()?;
        Ok((parts, parsed, port))
    };
    let py = http.py();
    let (parts, parsed, port) = match parse() {
        Err(error)
            if error.is_instance_of::<PyValueError>(py)
                || error.is_instance(py, &http.getattr("InvalidURL")?) =>
        {
            return Err(invalid("Недопустимый адрес или порт"));
        }
        result => result?,
    };
    agent_check_url(
        url,
        &parts,
        parsed.getattr("host")?.extract()?,
        port,
        trusted,
    )?;
    Ok(parsed)
}

pub(super) fn provider_url<'py>(py: Python<'py>, url: &str) -> PyResult<Obj<'py>> {
    let adapter = py.import("cleaner.egress.cloud")?;
    agent_checked_url(
        url,
        None,
        &adapter.getattr("urlsplit")?,
        &adapter.getattr("httpx")?,
    )
}

#[pyfunction]
fn agent_check_url(
    url: &str,
    parts: &Obj<'_>,
    parsed_host: &str,
    port: Option<u16>,
    trusted: Option<&Obj<'_>>,
) -> PyResult<()> {
    let netloc = parts.getattr("netloc")?.extract::<String>()?;
    if url
        .chars()
        .any(|c| space(c) || c <= '\x1f' || c == '\x7f' || matches!(c, '\\' | '?' | '#'))
        || netloc.ends_with(':')
        || port == Some(0)
        || parsed_host.is_empty()
    {
        return Err(invalid("Недопустимый адрес или порт"));
    }
    let scheme = parts.getattr("scheme")?.extract::<String>()?;
    let host = parts.getattr("hostname")?;
    let host = label(&host)?.to_lowercase();
    if host.is_empty() || !matches!(scheme.as_str(), "http" | "https") {
        return Err(invalid(if trusted.is_some() {
            "нужен адрес вида http://узел:порт/v1"
        } else {
            "нужен адрес вида https://узел/путь"
        }));
    }
    if netloc.contains('@') {
        return Err(invalid(if trusted.is_some() {
            "логин и пароль в адресе не указываются: ключ шлюза задаётся окружением службы"
        } else {
            "логин и пароль в адресе не указываются: ключ — в поле «Ключ»"
        }));
    }
    // A configured local gateway may listen on a mapped loopback. Preserve
    // the separate, stricter HTTP rule for cloud provider addresses.
    let loopback = if trusted.is_some() {
        local_loopback(&host)
    } else {
        host == "localhost" || ip(&host).is_some_and(|addr| addr.is_loopback())
    };
    if scheme == "http" && !loopback {
        return Err(invalid(
            "без TLS (http://) допускается только петлевой адрес",
        ));
    }
    let Some(trusted) = trusted else {
        return Ok(());
    };
    if host == "localhost" || trusted.contains(&host)? {
        return Ok(());
    }
    let Some(addr) = ip(&host).map(|ip| ip.to_canonical()) else {
        return Err(PyValueError::new_err(format!(
            "узла {host} нет в списке доверенных"
        )));
    };
    let registry = parts
        .py()
        .import("ipaddress")?
        .call_method1("ip_address", (addr.to_string(),))?;
    if addr.is_unspecified()
        || registry.getattr("is_link_local")?.is_truthy()?
        || matches!(addr, IpAddr::V6(v6) if u128::from(v6) >> 96 == 0x2001_0db8)
        || !(addr.is_loopback() || registry.getattr("is_private")?.is_truthy()?)
    {
        return Err(PyValueError::new_err(format!(
            "{host} — не петлевой и не частный адрес, и его нет в списке доверенных"
        )));
    }
    Ok(())
}

#[pyfunction]
fn agent_upstream(
    py: Python<'_>,
    host: &str,
    port: i64,
    scheme: &str,
    suffix: bool,
) -> PyResult<bool> {
    if scheme != "https" {
        return Err(invalid("адрес провайдера — только https://"));
    }
    if host.is_empty() || !(1..=65535).contains(&port) || suffix {
        return Err(invalid("нужен адрес вида https://узел/путь"));
    }
    let literal = ip(host).is_some();
    if literal && !network::public(py, host)? {
        return Err(invalid("адрес провайдера — не публичный"));
    }
    Ok(literal)
}

#[pyfunction]
fn agent_resolved(py: Python<'_>, records: &Obj<'_>) -> PyResult<String> {
    let mut first = None;
    for info in records.try_iter()? {
        let address = info?.get_item(4)?.get_item(0)?.str()?.extract::<String>()?;
        if !network::public(py, &address)? {
            return Err(invalid("адрес провайдера — не публичный"));
        }
        first.get_or_insert(address);
    }
    first.ok_or_else(|| invalid("имя провайдера не разрешилось"))
}

#[pyfunction]
fn agent_host_header(
    target: &Obj<'_>,
    scheme: &str,
    name: &str,
    port: i64,
    fragment: bool,
) -> PyResult<String> {
    if !(1..=65535).contains(&port) || fragment {
        return Err(invalid("invalid upstream"));
    }
    if scheme != "https"
        || !target.getattr("host")?.eq(name)?
        || !target.getattr("port")?.eq(port)?
    {
        return Err(invalid(
            "адрес запроса не совпадает с проверенным адресом провайдера",
        ));
    }
    let mut host = if name.contains(':') {
        format!("[{name}]")
    } else {
        name.to_owned()
    };
    if port != 443 {
        host.push(':');
        host.push_str(&port.to_string());
    }
    Ok(host)
}

// DNS authorization and TLS must use exactly the same IDNA representation.
#[pyfunction]
fn agent_raw_host(parsed: &Obj<'_>) -> PyResult<String> {
    let raw = parsed.getattr("raw_host")?;
    Ok(raw
        .call_method1("decode", ("ascii",))?
        .extract::<&str>()?
        .to_ascii_lowercase())
}

fn host_port(parsed: &Obj<'_>) -> PyResult<(String, i64)> {
    Ok((
        agent_raw_host(parsed)?,
        parsed
            .getattr("port")?
            .extract::<Option<i64>>()?
            .unwrap_or(443),
    ))
}

#[pyfunction]
fn agent_target(parsed: &Obj<'_>) -> PyResult<(String, i64, bool)> {
    let (host, port) = host_port(parsed)?;
    let literal = agent_upstream(
        parsed.py(),
        &host,
        port,
        parsed.getattr("scheme")?.extract()?,
        parsed.getattr("query")?.is_truthy()? || parsed.getattr("fragment")?.is_truthy()?,
    )?;
    Ok((host, port, literal))
}

#[pyfunction]
pub(super) fn upstream_address(py: Python<'_>, url: &str) -> PyResult<(String, i64)> {
    let (host, port, _) = agent_target(&provider_url(py, url)?)?;
    Ok((host, port))
}

#[pyfunction]
fn agent_public_target<'py>(
    url: &str,
    resolve: &Obj<'py>,
    stream: &Obj<'py>,
    target: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = resolve.py();
    let (host, port, literal) = agent_target(&provider_url(py, url)?)?;
    let address = if literal {
        host.clone()
    } else {
        let options = PyDict::new(py);
        options.set_item("type", stream)?;
        let records = match resolve.call((&host, port), Some(&options)) {
            Err(error) if error.is_instance_of::<PyOSError>(py) => {
                return Err(invalid("имя провайдера не разрешилось"));
            }
            records => records?,
        };
        agent_resolved(py, &records)?
    };
    target.call1((url, host, port, address))
}

#[pyfunction]
pub(super) fn agent_pin<'py>(
    parsed: &Obj<'py>,
    target: &Obj<'py>,
) -> PyResult<(Obj<'py>, Dict<'py>, Dict<'py>)> {
    let py = parsed.py();
    let (name, port) = host_port(parsed)?;
    let host = agent_host_header(
        target,
        parsed.getattr("scheme")?.extract()?,
        &name,
        port,
        parsed.getattr("fragment")?.is_truthy()?,
    )?;
    let options = PyDict::new(py);
    options.set_item("host", target.getattr("address")?)?;
    let pinned = parsed.call_method("copy_with", (), Some(&options))?;
    let headers = PyDict::new(py);
    headers.set_item("Host", host)?;
    let extensions = PyDict::new(py);
    extensions.set_item("sni_hostname", target.getattr("host")?)?;
    Ok((pinned, headers, extensions))
}

#[pyfunction]
pub(super) fn provider_session<'py>(
    py: Python<'py>,
    base_url: &str,
    seed: &str,
) -> PyResult<Dict<'py>> {
    let adapter = py.import("cleaner.egress.cloud")?;
    let parsed = adapter.call_method1("urlsplit", (base_url,))?;
    agent_session_headers(&parsed, seed, adapter.getattr("SESSION_HEADERS")?.cast()?)
}

#[pyfunction]
fn agent_session_headers<'py>(
    parsed: &Obj<'py>,
    seed: &str,
    names: &Dict<'py>,
) -> PyResult<Dict<'py>> {
    let headers = PyDict::new(parsed.py());
    let host = label(&parsed.getattr("hostname")?)?.to_lowercase();
    if let Some(name) = names.get_item(host)? {
        headers.set_item(name, super::super::stream::session_id(seed))?;
    }
    Ok(headers)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        local_loopback,
        agent_checked_url,
        agent_check_url,
        agent_upstream,
        agent_resolved,
        agent_host_header,
        agent_raw_host,
        agent_target,
        upstream_address,
        agent_public_target,
        agent_pin,
        provider_session,
        agent_session_headers
    );
    Ok(())
}
