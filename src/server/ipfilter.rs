//! Allow / deny lists (single addresses or CIDR ranges) and automatic bans
//! after repeated failed logins.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::config::ServerConfig;

/// One rule: an address with a prefix length, e.g. 192.168.1.0/24 or ::1/128.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpRule {
    net: IpAddr,
    bits: u8,
}

impl IpRule {
    /// Parse "1.2.3.4", "10.0.0.0/8", "fe80::/10". Returns None if it is not valid.
    pub fn parse(s: &str) -> Option<IpRule> {
        let s = s.trim();
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim().parse::<u8>().ok()?)),
            None => (s, None),
        };
        let net: IpAddr = addr.parse().ok()?;
        let net = net.to_canonical();
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        (bits <= max).then_some(IpRule { net, bits })
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => prefix_eq(&n.octets(), &a.octets(), self.bits),
            (IpAddr::V6(n), IpAddr::V6(a)) => prefix_eq(&n.octets(), &a.octets(), self.bits),
            _ => false,
        }
    }
}

fn prefix_eq(a: &[u8], b: &[u8], bits: u8) -> bool {
    let full = (bits / 8) as usize;
    if a[..full] != b[..full] {
        return false;
    }
    let rest = bits % 8;
    if rest == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rest);
    a[full] & mask == b[full] & mask
}

fn any_match(list: &[String], ip: IpAddr) -> bool {
    list.iter().filter_map(|s| IpRule::parse(s)).any(|r| r.matches(ip))
}

/// Whether the allow / deny lists let this address connect.
pub fn is_allowed(cfg: &ServerConfig, ip: IpAddr) -> bool {
    let allow: Vec<&String> = cfg.allow_ips.iter().filter(|s| !s.trim().is_empty()).collect();
    if !allow.is_empty() && !allow.iter().filter_map(|s| IpRule::parse(s)).any(|r| r.matches(ip)) {
        return false;
    }
    !any_match(&cfg.deny_ips, ip)
}

/// Failed logins and current bans, kept in memory.
#[derive(Default)]
pub struct Bans {
    failures: HashMap<IpAddr, Vec<Instant>>,
    banned: HashMap<IpAddr, Instant>,
}

impl Bans {
    pub fn is_banned(&mut self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match self.banned.get(&ip) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                self.banned.remove(&ip);
                false
            }
            None => false,
        }
    }

    /// Note a failed login. Returns true when the address has just been banned.
    pub fn record_failure(&mut self, ip: IpAddr, cfg: &ServerConfig) -> bool {
        if cfg.ban_after_failed == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        let now = Instant::now();
        let window = Duration::from_secs(cfg.ban_window_minutes.max(1) * 60);
        let list = self.failures.entry(ip).or_default();
        list.retain(|t| now.duration_since(*t) < window);
        list.push(now);
        if list.len() as u32 >= cfg.ban_after_failed {
            self.failures.remove(&ip);
            self.banned.insert(ip, now + Duration::from_secs(cfg.ban_minutes.max(1) * 60));
            return true;
        }
        false
    }

    pub fn unban(&mut self, ip: &str) -> bool {
        let Ok(ip) = ip.trim().parse::<IpAddr>() else { return false };
        let ip = ip.to_canonical();
        self.failures.remove(&ip);
        self.banned.remove(&ip).is_some()
    }

    /// Currently banned addresses with the seconds left.
    pub fn list(&mut self) -> Vec<(String, u64)> {
        let now = Instant::now();
        self.banned.retain(|_, until| *until > now);
        let mut v: Vec<(String, u64)> = self.banned.iter().map(|(ip, until)| (ip.to_string(), (*until - now).as_secs())).collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_v4() {
        let r = IpRule::parse("192.168.1.0/24").unwrap();
        assert!(r.matches(ip("192.168.1.0")));
        assert!(r.matches(ip("192.168.1.255")));
        assert!(!r.matches(ip("192.168.2.1")));
        let r = IpRule::parse("10.0.0.0/8").unwrap();
        assert!(r.matches(ip("10.200.3.4")));
        assert!(!r.matches(ip("11.0.0.1")));
        let r = IpRule::parse("172.16.0.0/12").unwrap();
        assert!(r.matches(ip("172.31.255.255")));
        assert!(!r.matches(ip("172.32.0.0")));
        let r = IpRule::parse("1.2.3.4").unwrap();
        assert!(r.matches(ip("1.2.3.4")));
        assert!(!r.matches(ip("1.2.3.5")));
        assert!(IpRule::parse("0.0.0.0/0").unwrap().matches(ip("8.8.8.8")));
        // IPv4 clients seen through an IPv6 socket still match.
        assert!(IpRule::parse("127.0.0.0/8").unwrap().matches(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn cidr_v6() {
        let r = IpRule::parse("fe80::/10").unwrap();
        assert!(r.matches(ip("fe80::1")));
        assert!(r.matches(ip("febf::1")));
        assert!(!r.matches(ip("fec0::1")));
        let r = IpRule::parse("2001:db8::/32").unwrap();
        assert!(r.matches(ip("2001:db8:ffff::1")));
        assert!(!r.matches(ip("2001:db9::1")));
        assert!(IpRule::parse("::1").unwrap().matches(ip("::1")));
        // Families never mix.
        assert!(!IpRule::parse("::/0").unwrap().matches(ip("1.2.3.4")));
    }

    #[test]
    fn bad_rules() {
        for s in ["", "1.2.3", "1.2.3.4/33", "::1/129", "abc", "1.2.3.4/x"] {
            assert!(IpRule::parse(s).is_none(), "{s}");
        }
    }

    #[test]
    fn allow_and_deny() {
        let mut cfg = ServerConfig::default();
        assert!(is_allowed(&cfg, ip("1.2.3.4")));
        cfg.deny_ips = vec!["1.2.3.0/24".into()];
        assert!(!is_allowed(&cfg, ip("1.2.3.4")));
        assert!(is_allowed(&cfg, ip("1.2.4.4")));
        cfg.allow_ips = vec!["127.0.0.1".into(), "1.2.0.0/16".into()];
        assert!(is_allowed(&cfg, ip("127.0.0.1")));
        assert!(is_allowed(&cfg, ip("1.2.4.4")));
        assert!(!is_allowed(&cfg, ip("1.2.3.4")), "deny wins");
        assert!(!is_allowed(&cfg, ip("8.8.8.8")));
    }

    #[test]
    fn auto_ban() {
        let cfg = ServerConfig { ban_after_failed: 3, ..ServerConfig::default() };
        let mut b = Bans::default();
        let a = ip("5.6.7.8");
        assert!(!b.record_failure(a, &cfg));
        assert!(!b.record_failure(a, &cfg));
        assert!(!b.is_banned(a));
        assert!(b.record_failure(a, &cfg));
        assert!(b.is_banned(a));
        assert_eq!(b.list().len(), 1);
        assert!(b.unban("5.6.7.8"));
        assert!(!b.is_banned(a));
    }
}
