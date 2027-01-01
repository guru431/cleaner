//! Address cache and allow-list decisions for the Python audit hook. The
//! application gets the allow-list afresh for each check; cached answers alone
//! never authorize a connection. Request-specific pins are never cached here.
use super::request::under;
use super::*;
use indexmap::{IndexMap, IndexSet};
use pyo3::exceptions::{PyAttributeError, PyException};
use pyo3::types::PyByteArray;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

fn ip(name: &str) -> Option<IpAddr> {
    let host = name.split('%').next()?;
    host.parse::<IpAddr>().ok().map(|addr| addr.to_canonical())
}

#[pyfunction]
fn agent_dns_ip(name: &str) -> Option<String> {
    ip(name).map(|address| address.to_string())
}

#[pyfunction]
fn agent_dns_local(name: &str) -> bool {
    name == "localhost" || ip(name).is_some_and(|address| address.is_loopback())
}

#[pyfunction]
fn agent_dns_name(name: &str, scope: Option<&str>) -> bool {
    !name.is_empty() && name != "localhost" && Some(name) != scope && ip(name).is_none()
}

#[pyfunction]
fn agent_dns_host(host: &Obj<'_>) -> PyResult<String> {
    let value = if host.is_instance_of::<PyBytes>() || host.is_instance_of::<PyByteArray>() {
        host.call_method1("decode", ("ascii", "replace"))?
    } else if host.is_truthy()? {
        host.str()?.into_any()
    } else {
        return Ok(String::new());
    };
    value
        .call_method0("strip")?
        .call_method1("rstrip", (".",))?
        .call_method0("lower")?
        .extract()
}

fn hosts(watch: &Obj<'_>, port: Option<&Obj<'_>>) -> PyResult<HashSet<String>> {
    let mut hosts = HashSet::new();
    for item in watch.call_method0("_targets")?.try_iter()? {
        let item = item?;
        if !item.is_truthy()? {
            continue;
        }
        let host = if let Ok(pair) = item.cast::<PyTuple>() {
            if let Some(port) = port
                && !port.is_none()
                && !pair.get_item(1)?.eq(port)?
            {
                continue;
            }
            pair.get_item(0)?
        } else {
            item
        };
        hosts.insert(agent_dns_host(&host)?);
    }
    Ok(hosts)
}

fn scoped<'py>(watch: &Obj<'py>, field: &str) -> PyResult<Obj<'py>> {
    match watch.getattr("_scope")?.getattr(field) {
        Err(err) if err.is_instance_of::<PyAttributeError>(watch.py()) => {
            Ok(watch.py().None().into_bound(watch.py()))
        }
        value => value,
    }
}

#[pyfunction]
fn agent_dns_pin(watch: &Obj<'_>, host: &Obj<'_>, address: &Obj<'_>) -> PyResult<()> {
    let name = agent_dns_host(host)?;
    if !name.is_empty()
        && scoped(watch, "name")?.eq(name)?
        && let Some(ip) = agent_dns_ip(&agent_dns_host(address)?)
    {
        scoped(watch, "addresses")?.call_method1("add", (ip,))?;
    }
    Ok(())
}

// Never publish a request-scoped DNS answer to the process-wide cache.
// Check the host before inspecting answers, even for the wrapped resolver.
#[pyfunction]
fn agent_dns_observe(
    watch: &Obj<'_>,
    host: &Obj<'_>,
    records: &Obj<'_>,
    limit: usize,
) -> PyResult<()> {
    let name = agent_dns_host(host)?;
    if !agent_dns_name(&name, scoped(watch, "name")?.extract()?) {
        return Ok(());
    }
    let mut found = IndexSet::new();
    for info in records.try_iter()? {
        found.insert(info?.get_item(4)?.get_item(0)?.str()?.extract::<String>()?);
    }
    under(watch.getattr("_lock")?, || {
        let now = watch.call_method0("_now")?.extract()?;
        watch
            .getattr("_resolved")?
            .cast::<AgentDns>()?
            .try_borrow_mut()?
            .remember(name, found.into_iter().collect(), now, limit);
        Ok(())
    })
}

#[pyfunction]
fn agent_watch_origin(mut frame: Obj<'_>, plumbing: Vec<String>) -> PyResult<String> {
    while !frame.is_none() {
        let name = frame
            .getattr("f_globals")?
            .call_method1("get", ("__name__", ""))?
            .str()?;
        let name = name.to_str()?;
        if !name.is_empty()
            && !plumbing.iter().any(|prefix| {
                name.strip_prefix(prefix)
                    .is_some_and(|tail| tail.is_empty() || tail.starts_with('.'))
            })
        {
            return Ok(name.to_owned());
        }
        frame = frame.getattr("f_back")?;
    }
    Ok("?".to_owned())
}

// DNS resolution calls back into the hook. Do not borrow the cache or hold
// the lock around _learn, _targets or the caller's reporting callback.
#[pyfunction]
fn agent_watch<'py>(
    watch: &Obj<'py>,
    event: &str,
    args: &Bound<'py, PyTuple>,
    ip_address: &Obj<'py>,
) -> PyResult<Option<(&'static str, Obj<'py>)>> {
    let py = watch.py();
    let none = || py.None().into_bound(py);
    let lookup = matches!(event, "socket.getaddrinfo" | "socket.gethostbyname");
    let (host, port) = match event {
        "socket.gethostbyaddr" => (args.get_item(0)?, none()),
        "socket.getaddrinfo" | "socket.gethostbyname" => (
            args.get_item(0)?,
            if args.len() > 1 {
                args.get_item(1)?
            } else {
                none()
            },
        ),
        "socket.connect" | "socket.sendto" | "socket.sendmsg" | "socket.getnameinfo" => {
            let address = args.get_item(usize::from(event != "socket.getnameinfo"))?;
            let Ok(addr) = address.cast::<PyTuple>() else {
                return Ok(None);
            }; // Unix-domain socket
            (
                addr.get_item(0)?,
                if addr.len() > 1 {
                    addr.get_item(1)?
                } else {
                    none()
                },
            )
        }
        _ => return Ok(None),
    };
    let name = agent_dns_host(&host)?;
    if lookup {
        let scope = scoped(watch, "name")?;
        if !agent_dns_name(&name, scope.extract()?) {
            return Ok(None);
        }
        if !hosts(watch, None)?.contains(&name) {
            return Ok(Some(("name", port)));
        }
        watch.call_method1("_learn", (name, port))?;
        return Ok(None);
    }
    if agent_dns_local(&name) {
        return Ok(None);
    }
    let allowed = hosts(watch, Some(&port))?;
    let pins = scoped(watch, "addresses")?.extract()?;
    let allow_pin = event == "socket.connect" && port.eq(443)?;
    let denied = under(watch.getattr("_lock")?, || {
        let now = watch.call_method0("_now")?.extract()?;
        let cache = watch.getattr("_resolved")?;
        Ok(cache
            .cast::<AgentDns>()?
            .borrow()
            .denied(&name, allowed, allow_pin, pins, now))
    })?;
    let Some(address) = denied else {
        return Ok(None);
    };
    let kind = if address == "name" {
        "name"
    } else if ip_address
        .call1((address,))?
        .getattr("is_private")?
        .is_truthy()?
    {
        "private"
    } else {
        "public"
    };
    Ok(Some((kind, port)))
}

#[pyfunction]
fn agent_watch_refuse(
    watch: &Obj<'_>,
    kind: &str,
    port: &Obj<'_>,
    origin: &str,
    limit: usize,
    refused: &Obj<'_>,
) -> PyResult<()> {
    let py = watch.py();
    let port = if port.is_instance_of::<PyInt>() || port.is_instance_of::<PyString>() {
        port.clone()
    } else {
        py.None().into_bound(py)
    };
    let key = (kind, &port, origin).into_pyobject(py)?;
    let fresh = under(watch.getattr("_lock")?, || {
        let reported = watch.getattr("_reported")?;
        if reported.len()? >= limit || reported.contains(&key)? {
            return Ok(false);
        }
        reported.call_method1("add", (&key,))?;
        Ok(true)
    })?;
    if fresh
        && let Err(err) = watch.call_method1("_report", key)
        && !err.is_instance_of::<PyException>(py)
    {
        return Err(err);
    }
    Err(PyErr::from_value(refused.call1((format!(
        "выход в сеть запрещён сторожем службы ({origin}, порт {port})"
    ),))?))
}

#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
struct AgentDns {
    records: HashMap<String, IndexMap<IpAddr, f64>>,
}

#[pymethods]
impl AgentDns {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __contains__(&self, host: &str) -> bool {
        self.records.contains_key(host)
    }

    fn remember(&mut self, host: String, values: Vec<String>, now: f64, limit: usize) {
        let answers = self.records.entry(host).or_default();
        for name in values {
            if let Some(address) = ip(&name) {
                answers.shift_remove(&address);
                answers.insert(address, now + 600.0);
            }
        }
        let count = answers.len().saturating_sub(limit);
        answers.drain(..count);
    }

    // Some("name") only when a hostname was refused, Some(ip) for a refused
    // literal. The caller reports the address class without logging the value.
    fn denied(
        &self,
        name: &str,
        hosts: HashSet<String>,
        allow_pin: bool,
        addresses: Option<HashSet<String>>,
        now: f64,
    ) -> Option<String> {
        let Some(address) = ip(name) else {
            return (!hosts.contains(name)).then(|| "name".to_owned());
        };
        if hosts.iter().any(|host| ip(host) == Some(address)) {
            return None;
        }
        let key = address.to_string();
        if allow_pin && addresses.is_some_and(|ips| ips.contains(&key)) {
            return None;
        }
        let cached = hosts.iter().any(|host| {
            self.records
                .get(host)
                .and_then(|values| values.get(&address))
                .is_some_and(|expires| *expires > now)
        });
        (!cached).then_some(key)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_dns_ip,
        agent_dns_local,
        agent_dns_name,
        agent_dns_host,
        agent_dns_observe,
        agent_watch_origin,
        agent_dns_pin,
        agent_watch,
        agent_watch_refuse
    );
    m.add_class::<AgentDns>()
}
