//! Address checks used after URL parsing and before and after DNS resolution.
//! This module does not resolve names or open sockets. Python supplies the
//! platform version of the special-purpose address registry (ipaddress).
use std::net::{IpAddr, Ipv4Addr};

fn public_target<E>(
    address: IpAddr,
    mut public: impl FnMut(IpAddr) -> Result<bool, E>,
) -> Result<bool, E> {
    if address.is_multicast() {
        return Ok(false);
    }
    let IpAddr::V6(v6) = address else {
        return public(address);
    };
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return if mapped.is_multicast() {
            Ok(false)
        } else {
            public(mapped.into())
        };
    }
    let bits = u128::from(v6);
    let prefix = bits >> 32;
    if prefix == 0 || bits >> 80 == 0x0064_ff9b_0001 || bits >> 118 == 0x3fb {
        // IPv4-compatible, local NAT64 with variable IPv4 offset, site-local.
        return Ok(false);
    }
    let mut unicast = |bits: u32| {
        let v4 = Ipv4Addr::from(bits);
        if v4.is_multicast() {
            Ok(false)
        } else {
            public(v4.into())
        }
    };
    let allowed = if prefix == 0x0064_ff9b_0000_0000_0000_0000 || prefix == 0xffff_0000 {
        // Well-known NAT64 /96, IPv4-translated /96.
        unicast(bits as u32)?
    } else if bits >> 112 == 0x2002 {
        unicast((bits >> 80) as u32)? // 6to4
    } else if bits >> 96 == 0x2001_0000 {
        // Teredo: server IPv4 and bitwise inverted client IPv4.
        unicast((bits >> 64) as u32)? && unicast(!(bits as u32))?
    } else {
        true
    };
    if allowed { public(address) } else { Ok(false) }
}

#[cfg(feature = "python")]
pub(super) fn public(py: pyo3::Python<'_>, value: &str) -> pyo3::PyResult<bool> {
    use pyo3::prelude::*;
    let Ok(ip) = value.parse::<IpAddr>() else {
        return Ok(false);
    };
    let registry = py.import("ipaddress")?;
    public_target(ip, |address| {
        registry
            .call_method1("ip_address", (address.to_string(),))?
            .getattr("is_global")?
            .is_truthy()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    #[test]
    fn embedded_ipv4_is_checked_before_public_ipv6() {
        let test = |s: &str| {
            public_target(s.parse().unwrap(), |ip| {
                Ok::<_, Infallible>(
                    !ip.is_loopback() && !matches!(ip, IpAddr::V4(v4) if v4.is_private()),
                )
            })
            .unwrap()
        };
        for s in [
            "64:ff9b::808:808",
            "::ffff:0:808:808",
            "2002:808:808::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(test(s), "{s}");
        }
        for s in [
            "64:ff9b::7f00:1",
            "::ffff:0:a00:10",
            "::ffff:224.0.0.1",
            "2002:c0a8:101::1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffa",
            "2001:0:7f00:1::f7f7:f7f7",
            "fec0::1",
            "feff::1",
            "64:ff9b:1::808:808",
            "::808:808",
        ] {
            assert!(!test(s), "{s}");
        }
    }
}
