//! Address cache and allow-list decisions for the Python audit hook. The
//! application gets the allow-list afresh for each check; cached answers alone
//! never authorize a connection. Request-specific pins are never cached here.
use super::*;
use indexmap::IndexMap;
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
    export!(m, agent_dns_ip, agent_dns_local, agent_dns_name);
    m.add_class::<AgentDns>()
}
