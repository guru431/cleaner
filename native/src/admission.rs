//! Server admission state. Each server owns its limits, usage and clock.
use crate::text::space;
use indexmap::IndexMap;
use std::collections::HashMap;
use std::net::Ipv4Addr;

type Usage = (u64, u64);
#[derive(Default)]
#[cfg_attr(feature = "python", pyo3::pyclass(module = "_cleaner_core"))]
pub struct QueueUsage {
    used: HashMap<Option<String>, Usage>,
    total: Usage,
}

impl QueueUsage {
    fn fits((count, bytes): Usage, (jobs, size): Usage, (max_jobs, max_bytes): Usage) -> bool {
        count.checked_add(jobs).is_some_and(|n| n <= max_jobs)
            && bytes.checked_add(size).is_some_and(|n| n <= max_bytes)
    }
    // Some(true) is the individual limit. Some(false) is the global one.
    pub fn reserve(
        &mut self,
        user: Option<String>,
        cost: Usage,
        personal: Usage,
        global: Usage,
    ) -> Option<bool> {
        let own = self.used.get(&user).copied().unwrap_or_default();
        if user.is_some() && !Self::fits(own, cost, personal) {
            return Some(true);
        }
        if !Self::fits(self.total, cost, global) {
            return Some(false);
        }
        self.total.0 += cost.0;
        self.total.1 += cost.1;
        if cost != (0, 0) {
            self.used.insert(user, (own.0 + cost.0, own.1 + cost.1));
        }
        None
    }
    pub fn release(&mut self, user: Option<String>, cost: Usage) -> Option<()> {
        if cost == (0, 0) {
            return Some(());
        }
        let current = self.used.get_mut(&user)?;
        *current = (
            current.0.checked_sub(cost.0)?,
            current.1.checked_sub(cost.1)?,
        );
        if *current == (0, 0) {
            self.used.remove(&user);
        }
        self.total.0 -= cost.0;
        self.total.1 -= cost.1;
        Some(())
    }
}

type Key = [u8; 32];
#[cfg_attr(feature = "python", pyo3::pyclass(subclass, module = "_cleaner_core"))]
pub struct Attempts {
    entries: IndexMap<Key, (usize, i64)>,
    free: usize,
    limit: f64,
    keep: usize,
}

impl Attempts {
    pub fn new(free: usize, limit: f64, keep: usize) -> Self {
        Self {
            entries: IndexMap::new(),
            free,
            limit,
            keep,
        }
    }
    fn delay(&self, (count, last): (usize, i64), now: i64) -> f64 {
        if count < self.free {
            return 0.0;
        }
        let seconds = (1u32 << (count - self.free).min(9)) as f64;
        (seconds.min(self.limit) - now.saturating_sub(last) as f64 / 1e6).max(0.0)
    }
    fn forget(&mut self, now: i64) {
        let mut oldest = None;
        let mut light = false;
        for (key, &entry) in &self.entries {
            if self.delay(entry, now) == 0.0 {
                oldest.get_or_insert(*key);
                light |= entry.0 < self.free;
            }
        }
        if light {
            self.entries.retain(|_, entry| entry.0 >= self.free);
        } else if let Some(key) = oldest {
            self.entries.shift_remove(&key);
        } else {
            self.entries.shift_remove_index(0);
        }
    }
    pub fn wait(&self, key: &Key, now: i64) -> f64 {
        self.entries
            .get(key)
            .map_or(0.0, |&entry| self.delay(entry, now))
    }
    pub fn fail(&mut self, key: Key, now: i64) {
        let (count, _) = self.entries.shift_remove(&key).unwrap_or_default();
        if self.entries.len() >= self.keep {
            self.forget(now);
        }
        self.entries.insert(key, (count.saturating_add(1), now));
    }
    pub fn cancel(&mut self, key: Key, success: bool) {
        if !success
            && let Some(entry) = self.entries.get_mut(&key)
            && entry.0 > 1
        {
            entry.0 -= 1;
        } else {
            self.entries.shift_remove(&key);
        }
    }
}

pub fn name(value: &str, limit: usize, login: bool) -> Result<&str, &'static str> {
    let stripped = value.trim_matches(space);
    if login && stripped.is_empty() {
        return Err("Укажите логин и роль");
    }
    if value.chars().any(char::is_control) || login && stripped.chars().count() > limit {
        return Err(if login {
            "Логин — не более 100 знаков без управляющих символов"
        } else {
            "В имени ключа недопустимы управляющие знаки"
        });
    }
    if stripped.is_empty() || stripped.chars().count() > limit {
        return Err("length");
    }
    Ok(stripped)
}

// Internally use half-open ranges. The exclusive end of 0.0.0.0/0 is 2^32.
type Network = (u32, u8);
type Range = (u64, u64);
fn ranges(nets: Vec<Network>) -> Option<Vec<Range>> {
    let mut out: Vec<Range> = vec![];
    for (ip, bits) in nets {
        let width = 1u64 << 32u8.checked_sub(bits)?;
        let start = u64::from(ip);
        if start % width != 0 {
            return None;
        }
        out.push((start, start + width));
    }
    out.sort_unstable();
    let mut merged: Vec<Range> = vec![];
    for (a, b) in out {
        if let Some((_, end)) = merged.last_mut().filter(|(_, end)| *end >= a) {
            *end = (*end).max(b);
        } else {
            merged.push((a, b));
        }
    }
    Some(merged)
}
fn subnets(ranges: Vec<Range>) -> Vec<Network> {
    let mut out = vec![];
    for (mut a, b) in ranges {
        while a < b {
            let shift = a.trailing_zeros().min((b - a).ilog2());
            out.push((a as u32, 32 - shift as u8));
            a += 1u64 << shift;
        }
    }
    out
}

pub fn networks(left: Vec<Network>, right: Vec<Network>, operation: &str) -> Option<Vec<Network>> {
    if operation == "union" {
        return Some(subnets(ranges(left.into_iter().chain(right).collect())?));
    }
    let remove = match operation {
        "exclude" => true,
        "intersection" => false,
        _ => return None,
    };
    let (a, b) = (ranges(left)?, ranges(right)?);
    let mut out = vec![];
    for (mut start, end) in a {
        let i = b.partition_point(|&(_, y)| y <= start);
        for &(x, y) in &b[i..] {
            if x >= end {
                break;
            }
            if remove {
                if start < x {
                    out.push((start, x));
                }
            } else {
                out.push((start.max(x), end.min(y)));
            }
            start = start.max(y);
        }
        if remove && start < end {
            out.push((start, end));
        }
    }
    Some(subnets(out))
}

pub fn permits(peer: &str, host: &str, allowed: &[Network]) -> bool {
    let Ok(ip) = peer.parse::<Ipv4Addr>() else {
        return false;
    };
    ip.is_loopback()
        || peer == host
        || allowed.iter().any(|&(address, bits)| {
            bits <= 32 && (ip.to_bits() ^ address).leading_zeros() >= u32::from(bits)
        })
}

pub fn change_networks(
    pool: Vec<Network>,
    allowed: Vec<Network>,
    action: &str,
    network: Network,
    peer: &str,
    host: &str,
) -> Result<Vec<Network>, &'static str> {
    let invalid = "Адрес или сеть выходит за пределы CLIENTS хоста";
    if networks(pool, vec![network], "intersection").ok_or(invalid)? != [network] {
        return Err(invalid);
    }
    let operation = match action {
        "allow" => "union",
        "revoke" => "exclude",
        _ => return Err("Неизвестное действие"),
    };
    let updated = networks(allowed.clone(), vec![network], operation).ok_or(invalid)?;
    if updated == allowed {
        return Err("Это правило уже действует");
    }
    if updated.len() > 256 {
        return Err("Список слишком велик. Объедините адреса в подсети");
    }
    if !permits(peer, host, &updated) {
        return Err("Нельзя закрыть доступ для своего текущего адреса");
    }
    Ok(updated)
}

#[cfg(feature = "python")]
#[path = "server_networks.rs"]
mod profile;
#[cfg(feature = "python")]
#[path = "reservations.rs"]
mod reservations;
#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::{
        exceptions::PyValueError,
        prelude::*,
        types::{PyBytes, PyDict},
    };

    #[pymethods]
    impl QueueUsage {
        #[new]
        fn create() -> Self {
            Self::default()
        }
        fn acquire(
            &mut self,
            user: Option<String>,
            cost: Usage,
            personal: Usage,
            global: Usage,
        ) -> Option<bool> {
            self.reserve(user, cost, personal, global)
        }
        fn give_back(&mut self, user: Option<String>, cost: Usage) -> PyResult<()> {
            self.release(user, cost)
                .ok_or_else(|| PyValueError::new_err("invalid reservation"))
        }
        fn usage(&self) -> Usage {
            self.total
        }
    }

    fn login_key(login: &Bound<'_, PyAny>) -> PyResult<Key> {
        use sha2::{Digest, Sha256};
        // Keep CPython's Unicode case conversion and lone-surrogate handling.
        let encoded = login
            .call_method0("lower")?
            .call_method1("encode", ("utf-8", "surrogatepass"))?;
        Ok(Sha256::digest(encoded.cast::<PyBytes>()?.as_bytes()).into())
    }

    #[pyfunction]
    fn throttle_key<'py>(login: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(login.py(), &login_key(login)?))
    }

    enum Attempt {
        Inspect,
        Record,
        Failure,
    }
    fn check_attempt(
        slf: &Bound<'_, Attempts>,
        login: &Bound<'_, PyAny>,
        action: Attempt,
    ) -> PyResult<f64> {
        let key = login_key(login)?;
        let free = slf.getattr("FREE")?.extract()?;
        let limit = slf.getattr("LIMIT")?.extract()?;
        let keep = slf.getattr("_KEEP")?.extract()?;
        let now = slf
            .getattr("clock")?
            .call_method0("now")?
            .call_method1("__sub__", (slf.getattr("_EPOCH")?,))?
            .call_method1("__floordiv__", (slf.getattr("_MICROSECOND")?,))?
            .extract()?;
        // No interpreter calls or GIL release between checking the delay
        // and accounting for this attempt. Argon2 runs after this returns.
        let mut table = slf.try_borrow_mut()?;
        (table.free, table.limit, table.keep) = (free, limit, keep);
        let wait = table.wait(&key, now);
        if matches!(action, Attempt::Failure) || (wait == 0.0 && matches!(action, Attempt::Record))
        {
            table.fail(key, now);
        }
        Ok(wait)
    }

    #[pymethods]
    impl Attempts {
        #[new]
        fn create(free: usize, limit: f64, keep: usize) -> Self {
            Self::new(free, limit, keep)
        }
        #[pyo3(name = "wait")]
        fn inspect(slf: &Bound<'_, Self>, login: &Bound<'_, PyAny>) -> PyResult<f64> {
            check_attempt(slf, login, Attempt::Inspect)
        }
        fn attempt(slf: &Bound<'_, Self>, login: &Bound<'_, PyAny>) -> PyResult<f64> {
            check_attempt(slf, login, Attempt::Record)
        }
        fn failed(slf: &Bound<'_, Self>, login: &Bound<'_, PyAny>) -> PyResult<()> {
            check_attempt(slf, login, Attempt::Failure).map(|_| ())
        }
        #[pyo3(name = "cancel")]
        fn revoke(slf: &Bound<'_, Self>, login: &Bound<'_, PyAny>) -> PyResult<()> {
            let key = login_key(login)?;
            slf.try_borrow_mut()?.cancel(key, false);
            Ok(())
        }
        fn succeeded(slf: &Bound<'_, Self>, login: &Bound<'_, PyAny>) -> PyResult<()> {
            let key = login_key(login)?;
            slf.try_borrow_mut()?.cancel(key, true);
            Ok(())
        }
        #[getter]
        fn failures<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyDict>> {
            let py = slf.py();
            let epoch = slf.getattr("_EPOCH")?;
            let unit = slf.getattr("_MICROSECOND")?;
            let out = PyDict::new(py);
            let entries = slf.try_borrow()?.entries.clone();
            for (key, (count, micros)) in entries {
                let delta = unit.call_method1("__mul__", (micros,))?;
                let time = epoch.call_method1("__add__", (delta,))?;
                out.set_item(PyBytes::new(py, &key), (count, time))?;
            }
            Ok(out)
        }
    }

    #[pyfunction]
    fn account_name(value: &str, limit: usize, login: bool) -> PyResult<&str> {
        name(value, limit, login).map_err(PyValueError::new_err)
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        reservations::register(m)?;
        m.add_class::<QueueUsage>()?;
        m.add_class::<Attempts>()?;
        m.add_function(wrap_pyfunction!(throttle_key, m)?)?;
        m.add_function(wrap_pyfunction!(account_name, m)?)?;
        profile::register(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn budget_does_not_change_on_rejection() {
        let mut queue = QueueUsage::default();
        let user = Some("test".into());
        assert_eq!(queue.reserve(user.clone(), (1, 10), (1, 10), (2, 20)), None);
        assert_eq!(
            queue.reserve(user.clone(), (1, 0), (1, 10), (2, 20)),
            Some(true)
        );
        assert_eq!(queue.reserve(None, (1, 11), (0, 0), (2, 20)), Some(false));
        assert_eq!(queue.total, (1, 10));
        assert!(queue.release(user, (1, 11)).is_none());
        assert_eq!(queue.total, (1, 10));
    }
    #[test]
    fn admission_at_the_microsecond_boundary() {
        let mut a = Attempts::new(1, 300.0, 2);
        a.fail([1; 32], 0);
        assert!(a.wait(&[1; 32], 999999) > 0.0);
        assert_eq!(a.wait(&[1; 32], 1000000), 0.0);
        a.cancel([1; 32], false);
        assert!(a.entries.is_empty());
    }
    #[test]
    fn all_addresses_include_the_last_address() {
        let all = vec![(0, 0)];
        let last = vec![(u32::MAX, 32)];
        let rest = networks(all.clone(), last.clone(), "exclude").unwrap();
        assert_eq!(rest.len(), 32);
        assert_eq!(
            networks(rest.clone(), last.clone(), "intersection"),
            Some(vec![])
        );
        assert_eq!(networks(rest, last, "union"), Some(all));
    }
}
