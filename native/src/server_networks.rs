//! Validate an IPv4 profile once. Request admission uses the frozen ranges
//! directly. Only the settings page needs Python IPv4Network objects.
use super::{Network, change_networks, networks, permits, space};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyTuple};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

const SETTING: &str = "access.client_networks";
const INVALID: &str = "Укажите IPv4-адрес или адрес сети с длиной префикса";

fn prefix(text: &str) -> Option<u8> {
    if !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit()) {
        return text.parse::<u8>().ok().filter(|n| *n <= 32);
    }
    // IPv4Network accepts dotted netmasks as well as inverted host masks.
    let bits = text.parse::<Ipv4Addr>().ok()?.to_bits();
    if bits.leading_ones() + bits.trailing_zeros() == 32 {
        Some(bits.leading_ones() as u8)
    } else if bits.leading_zeros() + bits.trailing_ones() == 32 {
        Some(bits.leading_zeros() as u8)
    } else {
        None
    }
}

fn parse_network(raw: &str) -> Option<Network> {
    let (address, mask) = raw.split_once('/').unwrap_or((raw, "32"));
    let ip = address.parse::<Ipv4Addr>().ok()?.to_bits();
    let len = prefix(mask)?;
    (ip.trailing_zeros() >= u32::from(32 - len)).then_some((ip, len))
}

fn parse(raw: &str) -> PyResult<Network> {
    parse_network(raw).ok_or_else(|| PyValueError::new_err(INVALID))
}

fn list(text: &str) -> PyResult<Vec<Network>> {
    text.split(space)
        .filter(|net| !net.is_empty())
        .map(parse)
        .collect()
}

fn projected<'py>(py: Python<'py>, values: &[Network]) -> PyResult<Bound<'py, PyTuple>> {
    let network = py.import("ipaddress")?.getattr("IPv4Network")?;
    let nets = values
        .iter()
        .map(|value| network.call1((*value,)))
        .collect::<PyResult<Vec<_>>>()?;
    PyTuple::new(py, nets)
}

#[pyclass(frozen, module = "_cleaner_core")]
struct NetworkAccess {
    #[pyo3(get)]
    host_ip: String,
    pool: Vec<Network>,
    allowed: Vec<Network>,
}

#[pymethods]
impl NetworkAccess {
    #[new]
    fn new(host_ip: String, pool: &Bound<'_, PyAny>, allowed: &Bound<'_, PyAny>) -> PyResult<Self> {
        fn extract(values: &Bound<'_, PyAny>) -> PyResult<Vec<Network>> {
            values
                .try_iter()?
                .map(|net| parse(net?.str()?.extract()?))
                .collect()
        }
        Ok(Self {
            host_ip,
            pool: extract(pool)?,
            allowed: extract(allowed)?,
        })
    }

    #[staticmethod]
    fn load(
        repo: &Bound<'_, PyAny>,
        host_ip: String,
        clients: Option<&str>,
    ) -> PyResult<Option<Self>> {
        let saved: Option<String> = repo.call_method1("setting", (SETTING,))?.extract()?;
        if clients.is_none() && saved.is_none() {
            return Ok(None);
        }
        let profile = clients.unwrap_or_default().trim_matches(space);
        if profile.is_empty() {
            return Err(PyValueError::new_err(
                "Для сетевого доступа нужен список CLIENTS из профиля хоста",
            ));
        }
        let pool = networks(list(profile)?, vec![], "union")
            .ok_or_else(|| PyValueError::new_err(INVALID))?;
        // A restored database may belong to another host. Missing rules
        // mean the whole pool, explicitly empty rules mean no remote peers.
        let allowed = match saved {
            None => pool.clone(),
            Some(text) => networks(list(&text)?, pool.clone(), "intersection")
                .ok_or_else(|| PyValueError::new_err(INVALID))?,
        };
        Ok(Some(Self {
            host_ip,
            pool,
            allowed,
        }))
    }

    #[getter]
    fn pool<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        projected(py, &self.pool)
    }

    #[getter]
    fn allowed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        projected(py, &self.allowed)
    }

    #[getter]
    fn blocked<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let blocked = networks(self.pool.clone(), self.allowed.clone(), "exclude")
            .ok_or_else(|| PyValueError::new_err(INVALID))?;
        projected(py, &blocked)
    }

    #[getter]
    fn revision(&self, py: Python<'_>) -> PyResult<String> {
        let previous = PyTuple::new(py, [self.pool(py)?, self.allowed(py)?])?;
        Ok(format!(
            "{:x}",
            Sha256::digest(previous.repr()?.to_str()?.as_bytes())
        ))
    }

    fn permits(&self, peer: &str) -> bool {
        permits(peer, &self.host_ip, &self.allowed)
    }

    fn change(&self, action: &str, value: &str, peer: &str) -> PyResult<Self> {
        let network = parse(value.trim_matches(space))?;
        let allowed = change_networks(
            self.pool.clone(),
            self.allowed.clone(),
            action,
            network,
            peer,
            &self.host_ip,
        )
        .map_err(PyValueError::new_err)?;
        Ok(Self {
            host_ip: self.host_ip.clone(),
            pool: self.pool.clone(),
            allowed,
        })
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("NETWORKS_KEY", SETTING)?;
    m.add_class::<NetworkAccess>()
}
