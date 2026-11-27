use core::{
    fmt::{self, Write},
    net::{Ipv4Addr, Ipv6Addr},
};

pub(super) fn hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.rsplit('.').next().is_some_and(|last| {
            !last.bytes().all(|b| b.is_ascii_digit())
                && !last
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        && value.split('.').all(|label| {
            let label = label.as_bytes();
            label.len() <= 63
                && label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        })
}

pub(super) fn host(origin: &str) -> Option<&str> {
    let value = origin.strip_prefix("https://")?;
    let (host, remainder) = if let Some(ip) = value.strip_prefix('[') {
        let (addr, remainder) = ip.split_once(']')?;
        if !canonical_ip(addr, addr.parse::<Ipv6Addr>().ok()?) {
            return None;
        }
        (&value[..addr.len() + 2], remainder)
    } else {
        let split = value.find(':').unwrap_or(value.len());
        let (host, remainder) = value.split_at(split);
        if host
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b'.')
        {
            if !canonical_ip(host, host.parse::<Ipv4Addr>().ok()?) {
                return None;
            }
        } else if !hostname(host) {
            return None;
        }
        (host, remainder)
    };
    if let Some(port) = remainder.strip_prefix(':') {
        if port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok()? == 443
        {
            return None;
        }
    } else if !remainder.is_empty() {
        return None;
    }
    Some(host)
}

fn canonical_ip(text: &str, addr: impl fmt::Display) -> bool {
    struct Compare<'a>(&'a str);
    impl Write for Compare<'_> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0 = self.0.strip_prefix(s).ok_or(fmt::Error)?;
            Ok(())
        }
    }
    let mut out = Compare(text);
    write!(out, "{addr}").is_ok() && out.0.is_empty()
}
