use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

// Per-address capacity permits a typo. The shared budget bounds guesses
// even when they come from different networks.
const IP_REFILL: Duration = Duration::from_secs(15);
const IP_BURST: u32 = 3;
const GLOBAL_REFILL: Duration = Duration::from_secs(5);
const GLOBAL_BURST: u32 = 8;

#[derive(Default)]
pub(super) struct Limits {
    global: Option<Instant>,
    ips: HashMap<Option<IpAddr>, Instant>,
}

impl Limits {
    /// Each instant is when its bucket next becomes full. Commit both
    /// charges together, and only track IPs admitted by the shared budget.
    pub(super) fn admit(&mut self, ip: Option<IpAddr>, now: Instant) -> bool {
        let ip = ip.map(network);
        let global = self.global.unwrap_or(now).max(now) + GLOBAL_REFILL;
        let local = self.ips.get(&ip).copied().unwrap_or(now).max(now) + IP_REFILL;
        if local > now + IP_REFILL * IP_BURST || global > now + GLOBAL_REFILL * GLOBAL_BURST {
            return false;
        }
        self.global = Some(global);
        self.ips.retain(|_, full| *full > now);
        self.ips.insert(ip, local);
        true
    }
}

fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_addresses_cannot_exceed_the_shared_budget() {
        let mut limits = Limits::default();
        let now = Instant::now();
        for host in 1..=8 {
            assert!(limits.admit(Some([192, 0, 2, host].into()), now));
        }
        let other = Some([192, 0, 2, 99].into());
        assert!(!limits.admit(other, now + Duration::from_secs(4)));
        assert!(limits.admit(other, now + Duration::from_secs(5)));
    }

    #[test]
    fn ipv6_interface_addresses_share_one_prefix_budget() {
        let mut limits = Limits::default();
        let now = Instant::now();
        for id in 1..=3 {
            assert!(limits.admit(Some(format!("2001:db8::{id}").parse().unwrap()), now));
        }
        assert!(!limits.admit(Some("2001:db8::4".parse().unwrap()), now));
        assert!(limits.admit(Some("2001:db8:0:1::4".parse().unwrap()), now));
    }
}
