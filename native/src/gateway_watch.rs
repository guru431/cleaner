//! Address cache and allow-list decisions for the Python audit hook. The
//! application gets the allow-list afresh for each check; cached answers alone
//! never authorize a connection. Request-specific pins are never cached here.
use super::*;
use indexmap::{IndexMap, IndexSet};
use pyo3::exceptions::{PyAttributeError, PyException, PyOSError};
use pyo3::types::{PyByteArray, PySet};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;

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
    if let Ok(value) = host.extract::<&str>()
        && value.is_ascii()
    {
        return Ok(value
            .trim_matches(crate::text::space)
            .trim_end_matches('.')
            .to_ascii_lowercase());
    }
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

fn local<'py>(scope: &Obj<'py>, field: &str) -> PyResult<Obj<'py>> {
    match scope.getattr(field) {
        Err(err) if err.is_instance_of::<PyAttributeError>(scope.py()) => {
            Ok(scope.py().None().into_bound(scope.py()))
        }
        value => value,
    }
}

// Name and allowed addresses form a single thread-local value. Restoring it
// in one operation also restores the outer pins after a nested request fails.
#[pyclass(module = "_cleaner_core")]
struct Pin {
    name: String,
    addresses: HashSet<IpAddr>,
}

#[pyclass(module = "_cleaner_core")]
struct WatchScope {
    scope: Py<PyAny>,
    name: String,
    previous: Option<(std::thread::ThreadId, Py<PyAny>)>,
}

#[pymethods]
impl WatchScope {
    fn __enter__(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.previous.is_some() {
            return Err(invalid("область запроса уже открыта"));
        }
        let scope = self.scope.bind(py);
        let previous = local(scope, "pin")?;
        scope.setattr(
            "pin",
            Pin {
                name: self.name.clone(),
                addresses: HashSet::new(),
            },
        )?;
        self.previous = Some((std::thread::current().id(), previous.unbind()));
        Ok(())
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        _ty: &Obj<'_>,
        _value: &Obj<'_>,
        _trace: &Obj<'_>,
    ) -> PyResult<()> {
        if let Some((owner, previous)) = &self.previous {
            if *owner != std::thread::current().id() {
                return Err(invalid("область запроса открыта в другом потоке"));
            }
            self.scope.bind(py).setattr("pin", previous)?;
            self.previous = None;
        }
        Ok(())
    }
}

fn scoped<'py>(watch: &Obj<'py>) -> PyResult<Option<Bound<'py, Pin>>> {
    let scope = watch.cast::<AgentWatch>()?.get().scope.bind(watch.py());
    Ok(local(scope, "pin")?.extract()?)
}

fn shared_name(watch: &Obj<'_>, name: &str) -> PyResult<bool> {
    let pin = scoped(watch)?;
    let pin = pin.as_ref().map(|p| p.try_borrow()).transpose()?;
    Ok(agent_dns_name(
        name,
        pin.as_ref().map(|pin| pin.name.as_str()),
    ))
}

#[pyfunction]
fn agent_dns_pin(watch: &Obj<'_>, host: &Obj<'_>, address: &Obj<'_>) -> PyResult<()> {
    let name = agent_dns_host(host)?;
    if !name.is_empty()
        && let Some(pin) = scoped(watch)?
        && let Some(ip) = ip(&agent_dns_host(address)?)
    {
        let mut pin = pin.try_borrow_mut()?;
        if pin.name == name {
            pin.addresses.insert(ip);
        }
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
    if !shared_name(watch, &name)? {
        return Ok(());
    }
    let mut found = IndexSet::new();
    for info in records.try_iter()? {
        found.insert(info?.get_item(4)?.get_item(0)?.str()?.extract::<String>()?);
    }
    remember(watch, name, found, limit)
}

fn remember(watch: &Obj<'_>, name: String, found: IndexSet<String>, limit: usize) -> PyResult<()> {
    let now = watch.call_method0("_now")?.extract()?;
    let guard = watch.cast::<AgentWatch>()?.get();
    let _lock = locked(watch.py(), &guard.lock)?;
    guard._resolved.try_borrow_mut(watch.py())?.remember(
        name,
        found.into_iter().collect(),
        now,
        limit,
    );
    Ok(())
}

// Recursive getaddrinfo events still check the allow-list but cannot start
// another lookup. Never keep this flag set after a resolver exception.
fn learn(watch: &Obj<'_>, name: &str, port: &Obj<'_>) -> PyResult<()> {
    let py = watch.py();
    let scope = watch.cast::<AgentWatch>()?.get().scope.bind(py);
    if local(scope, "active")?.is_truthy()? {
        return Ok(());
    }
    let adapter = py.import("cleaner.egress.watch")?;
    let options = PyDict::new(py);
    options.set_item("proto", adapter.getattr("socket")?.getattr("IPPROTO_TCP")?)?;
    let port = if port.is_none() {
        443u16.into_pyobject(py)?.into_any()
    } else {
        port.clone()
    };
    scope.setattr("active", true)?;
    let records = watch.call_method("_resolve", (name, port), Some(&options));
    scope.setattr("active", false)?;
    match records {
        Err(error) if error.is_instance_of::<PyOSError>(py) => Ok(()),
        records => agent_dns_observe(
            watch,
            &text(py, name),
            &records?,
            adapter.getattr("_KEEP_ADDRESSES")?.extract()?,
        ),
    }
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
// the lock around learn, _targets or the caller's reporting callback.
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
        if !shared_name(watch, &name)? {
            return Ok(None);
        }
        if !hosts(watch, None)?.contains(&name) {
            return Ok(Some(("name", port)));
        }
        learn(watch, &name, &port)?;
        return Ok(None);
    }
    if agent_dns_local(&name) {
        return Ok(None);
    }
    let allowed = hosts(watch, Some(&port))?;
    if event == "socket.connect"
        && port.eq(443)?
        && let Some(address) = ip(&name)
        && let Some(pin) = scoped(watch)?
        && pin.try_borrow()?.addresses.contains(&address)
    {
        return Ok(None);
    }
    let now = watch.call_method0("_now")?.extract()?;
    let guard = watch.cast::<AgentWatch>()?.get();
    let denied = {
        let _lock = locked(py, &guard.lock)?;
        guard._resolved.try_borrow(py)?.denied(&name, allowed, now)
    };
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
    let guard = watch.cast::<AgentWatch>()?.get();
    let fresh = {
        let _lock = locked(py, &guard.lock)?;
        let reported = guard._reported.bind(py);
        let fresh = reported.len() < limit && !reported.contains(&key)?;
        if fresh {
            reported.add(&key)?;
        }
        fresh
    };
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

// The Python subclass owns the resolver, clock, settings and reporting
// callbacks. A callback can re-enter this object from a Python audit hook.
#[pyclass(frozen, subclass, module = "_cleaner_core")]
struct AgentWatch {
    scope: Py<PyAny>,
    lock: Mutex<()>,
    #[pyo3(get)]
    _resolved: Py<AgentDns>,
    #[pyo3(get)]
    _reported: Py<PySet>,
}

#[pymethods]
impl AgentWatch {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(
        py: Python<'_>,
        _args: &Bound<'_, PyTuple>,
        _kwargs: Option<&Dict<'_>>,
    ) -> PyResult<Self> {
        let threading = py.import("threading")?;
        Ok(Self {
            scope: threading.call_method0("local")?.unbind(),
            lock: Mutex::new(()),
            _resolved: Py::new(py, AgentDns::default())?,
            _reported: PySet::empty(py)?.unbind(),
        })
    }

    fn scope(&self, name: &Obj<'_>) -> PyResult<WatchScope> {
        Ok(WatchScope {
            scope: self.scope.clone_ref(name.py()),
            name: agent_dns_host(name)?,
            previous: None,
        })
    }

    fn pin(slf: &Bound<'_, Self>, host: &Obj<'_>, address: &Obj<'_>) -> PyResult<()> {
        agent_dns_pin(slf, host, address)
    }

    fn _remember(slf: &Bound<'_, Self>, name: String, found: &Obj<'_>) -> PyResult<()> {
        let limit = slf
            .py()
            .import("cleaner.egress.watch")?
            .getattr("_KEEP_ADDRESSES")?
            .extract()?;
        remember(
            slf,
            name,
            found
                .try_iter()?
                .map(|s| s?.extract())
                .collect::<PyResult<_>>()?,
            limit,
        )
    }

    fn decide(
        slf: &Bound<'_, Self>,
        event: &str,
        args: &Bound<'_, PyTuple>,
    ) -> PyResult<Option<&'static str>> {
        let ip_address = slf.py().import("ipaddress")?.getattr("ip_address")?;
        Ok(agent_watch(slf, event, args, &ip_address)?.map(|(kind, _)| kind))
    }

    fn _check(slf: &Bound<'_, Self>, event: &str, args: &Bound<'_, PyTuple>) -> PyResult<()> {
        let py = slf.py();
        let ip_address = py.import("ipaddress")?.getattr("ip_address")?;
        if let Some((kind, port)) = agent_watch(slf, event, args, &ip_address)? {
            let adapter = py.import("cleaner.egress.watch")?;
            agent_watch_refuse(
                slf,
                kind,
                &port,
                adapter.call_method0("_origin")?.extract()?,
                adapter.getattr("_KEEP_REPORTS")?.extract()?,
                &adapter.getattr("EgressRefused")?,
            )?;
        }
        Ok(())
    }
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
    fn denied(&self, name: &str, hosts: HashSet<String>, now: f64) -> Option<String> {
        let Some(address) = ip(name) else {
            return (!hosts.contains(name)).then(|| "name".to_owned());
        };
        if hosts.iter().any(|host| ip(host) == Some(address)) {
            return None;
        }
        let key = address.to_string();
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
    m.add_class::<AgentWatch>()?;
    m.add_class::<AgentDns>()
}
