//! Trusted forwarded-IP resolution for client-IP logging (#224).
//!
//! The server records a requestor IP with each session request.
//! Behind a reverse proxy the immediate TCP peer is the proxy, so
//! the client address arrives in `X-Forwarded-For` — a header any
//! direct client can spoof. Forwarded headers are therefore only
//! honoured when the immediate peer is in the explicitly
//! configured trusted-proxy list; the default list is empty and
//! trusts none. No proxy product is assumed: configuration states
//! the trust list, deployment supplies the values.
//!
//! RFC 7239 `Forwarded` is deliberately not supported: one header
//! format is one parser to get right, and `X-Forwarded-For` is
//! what proxies emit by default. A deployment whose proxy only
//! sends `Forwarded` gets peer addresses recorded until support
//! is added deliberately.

use std::net::IpAddr;

/// Maximum `X-Forwarded-For` entries considered. A longer chain is
/// malformed, not truncated: truncation could promote an
/// attacker-chosen entry to client IP.
pub const MAX_FORWARDED_ENTRIES: usize = 32;

/// One trusted-proxy network: a bare address is a host route
/// (`/32` or `/128`), `address/prefix` is a CIDR range. Host bits
/// in a CIDR address are masked off, so `10.0.0.1/8` trusts
/// `10.0.0.0/8`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TrustedNetwork {
    network: IpAddr,
    prefix_len: u8,
}

impl TrustedNetwork {
    fn parse(text: &str) -> Result<Self, String> {
        let (address_text, prefix_text) = text
            .split_once('/')
            .map_or((text, None), |(address, prefix)| (address, Some(prefix)));
        let address: IpAddr = address_text
            .parse()
            .map_err(|_| format!("invalid trusted-proxy address: {text}"))?;
        let max_prefix = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        // A bare address is a host route. Digits only for an
        // explicit prefix: `u8::from_str` would also accept a
        // leading `+`, which is not CIDR notation.
        let prefix_len = match prefix_text {
            Some(prefix) => {
                if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(format!("invalid trusted-proxy prefix: {text}"));
                }
                prefix
                    .parse()
                    .map_err(|_| format!("invalid trusted-proxy prefix: {text}"))?
            }
            None => max_prefix,
        };
        if prefix_len > max_prefix {
            return Err(format!("trusted-proxy prefix too long: {text}"));
        }
        // An IPv4-mapped range at or below the mapped /96 is the
        // corresponding IPv4 range, matching how mapped peers and
        // chain entries are canonicalised before trust checks.
        let (address, prefix_len) = match address {
            IpAddr::V6(v6) if prefix_len >= 96 => {
                v6.to_ipv4_mapped().map_or((address, prefix_len), |v4| {
                    (IpAddr::V4(v4), prefix_len - 96)
                })
            }
            _ => (address, prefix_len),
        };
        Ok(Self {
            network: mask(address, prefix_len),
            prefix_len,
        })
    }

    fn contains(self, address: IpAddr) -> bool {
        // Families never match across: a v4 network does not trust
        // a v6 peer or the reverse. IPv4-mapped peers are
        // canonicalised to v4 before this check.
        match (self.network, address) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask(address, self.prefix_len) == self.network
            }
            _ => false,
        }
    }
}

/// Zero the host bits of `address` beyond `prefix_len`.
fn mask(address: IpAddr, prefix_len: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let masked = if prefix_len == 0 {
                0
            } else {
                bits & (u32::MAX << (32 - u32::from(prefix_len)))
            };
            IpAddr::V4(masked.into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let masked = if prefix_len == 0 {
                0
            } else {
                bits & (u128::MAX << (128 - u32::from(prefix_len)))
            };
            IpAddr::V6(masked.into())
        }
    }
}

/// Canonical form for trust checks and recording: an
/// IPv4-mapped IPv6 address (`::ffff:192.0.2.1`, as a dual-stack
/// listener reports a v4 peer) is the v4 address.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// Explicit trusted-proxy configuration. Empty trusts none, which
/// is the default: forwarded headers are ignored entirely.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustedProxies {
    networks: Vec<TrustedNetwork>,
}

impl TrustedProxies {
    /// Parse a comma-separated list of addresses and CIDR ranges,
    /// as in `MUSECUTOR_TRUSTED_PROXIES`. An empty string trusts
    /// none. Any malformed entry fails the whole parse so a typo
    /// cannot silently widen or narrow trust.
    ///
    /// # Errors
    ///
    /// Returns a message naming the malformed entry.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut networks = Vec::new();
        for entry in text.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            networks.push(TrustedNetwork::parse(entry)?);
        }
        Ok(Self { networks })
    }

    /// Whether `address` is a trusted proxy hop.
    #[must_use]
    pub fn trusts(&self, address: IpAddr) -> bool {
        let address = canonical(address);
        self.networks
            .iter()
            .any(|network| network.contains(address))
    }

    /// Resolve the client IP for a request from `peer` carrying
    /// the given `X-Forwarded-For` header values. Each value is
    /// one header line; `None` is a present header line that is
    /// not valid text.
    ///
    /// An untrusted peer's headers are ignored: the peer is the
    /// client. A trusted peer's chain is walked right to left,
    /// skipping trusted hops; the first untrusted entry is the
    /// client, and entries left of it (which that client could
    /// have spoofed) are disregarded. If every entry is trusted,
    /// the leftmost entry is the client. A malformed header from
    /// a trusted peer fails safe to the peer address and is
    /// flagged in the result, never to a header-chosen value.
    #[must_use]
    pub fn resolve(&self, peer: IpAddr, forwarded_for: &[Option<&str>]) -> ResolvedClientIp {
        let peer = canonical(peer);
        let peer_result = |malformed| ResolvedClientIp {
            client_ip: peer,
            peer_ip: peer,
            malformed_forwarded_for: malformed,
        };
        if !self.trusts(peer) {
            return peer_result(false);
        }
        if forwarded_for.is_empty() {
            return peer_result(false);
        }
        let mut entries: Vec<IpAddr> = Vec::new();
        for value in forwarded_for {
            let Some(value) = value else {
                return peer_result(true);
            };
            for entry in value.split(',') {
                let entry = entry.trim();
                // Bare addresses only: ports, brackets, and
                // `unknown` placeholders are malformed, as is an
                // empty entry from a doubled or trailing comma.
                let Ok(address) = entry.parse::<IpAddr>() else {
                    return peer_result(true);
                };
                entries.push(canonical(address));
                if entries.len() > MAX_FORWARDED_ENTRIES {
                    return peer_result(true);
                }
            }
        }
        if entries.is_empty() {
            return peer_result(true);
        }
        let client_ip = entries
            .iter()
            .rev()
            .find(|entry| !self.trusts(**entry))
            .copied()
            .unwrap_or(entries[0]);
        ResolvedClientIp {
            client_ip,
            peer_ip: peer,
            malformed_forwarded_for: false,
        }
    }
}

/// Outcome of client-IP resolution: the address to record as the
/// requestor, the immediate peer it arrived from, and whether a
/// trusted peer sent a malformed forwarded header (logged by the
/// caller; the client IP already failed safe to the peer).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedClientIp {
    /// Resolved client address, recorded as the requestor IP.
    pub client_ip: IpAddr,
    /// Immediate TCP peer address, kept where it differs.
    pub peer_ip: IpAddr,
    /// A trusted peer presented a malformed `X-Forwarded-For`.
    pub malformed_forwarded_for: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn no_trust_configured_ignores_forwarded_headers() {
        let trusted = TrustedProxies::parse("").unwrap();
        assert_eq!(trusted, TrustedProxies::default());
        let resolved = trusted.resolve(ip("192.0.2.1"), &[Some("203.0.113.9")]);
        assert_eq!(resolved.client_ip, ip("192.0.2.1"));
        assert_eq!(resolved.peer_ip, ip("192.0.2.1"));
        assert!(!resolved.malformed_forwarded_for);
    }

    #[test]
    fn spoofed_header_from_untrusted_peer_is_ignored() {
        let trusted = TrustedProxies::parse("10.0.0.0/8").unwrap();
        // Peer outside the trust list presenting a chain, even a
        // malformed one: peer is the client, header disregarded.
        for header in ["203.0.113.9", "not-an-ip", ""] {
            let resolved = trusted.resolve(ip("192.0.2.1"), &[Some(header)]);
            assert_eq!(resolved.client_ip, ip("192.0.2.1"), "header {header:?}");
            assert!(!resolved.malformed_forwarded_for, "header {header:?}");
        }
    }

    #[test]
    fn trusted_single_hop_resolves_client() {
        let trusted = TrustedProxies::parse("10.0.0.1").unwrap();
        let resolved = trusted.resolve(ip("10.0.0.1"), &[Some("203.0.113.9")]);
        assert_eq!(resolved.client_ip, ip("203.0.113.9"));
        assert_eq!(resolved.peer_ip, ip("10.0.0.1"));
        assert!(!resolved.malformed_forwarded_for);
        // Trusted peer with no header: the peer itself is client.
        let resolved = trusted.resolve(ip("10.0.0.1"), &[]);
        assert_eq!(resolved.client_ip, ip("10.0.0.1"));
    }

    #[test]
    fn multi_hop_chain_skips_trusted_hops_right_to_left() {
        let trusted = TrustedProxies::parse("10.0.0.0/8, 172.16.0.0/12").unwrap();
        // Client, then two trusted proxies, peer is the last one.
        let resolved =
            trusted.resolve(ip("10.0.0.1"), &[Some("203.0.113.9, 172.16.0.2, 10.0.0.2")]);
        assert_eq!(resolved.client_ip, ip("203.0.113.9"));
        // Mixed trust: an untrusted middle hop stops the walk, so
        // the spoofable entry left of it is disregarded.
        let resolved = trusted.resolve(
            ip("10.0.0.1"),
            &[Some("203.0.113.9, 198.51.100.7, 10.0.0.2")],
        );
        assert_eq!(resolved.client_ip, ip("198.51.100.7"));
        // Every hop trusted: leftmost entry is the client.
        let resolved = trusted.resolve(ip("10.0.0.1"), &[Some("172.16.0.9, 10.0.0.2")]);
        assert_eq!(resolved.client_ip, ip("172.16.0.9"));
        // Repeated header lines form one chain in order.
        let resolved = trusted.resolve(ip("10.0.0.1"), &[Some("203.0.113.9"), Some("10.0.0.2")]);
        assert_eq!(resolved.client_ip, ip("203.0.113.9"));
    }

    #[test]
    fn malformed_header_from_trusted_peer_fails_safe_to_peer() {
        let trusted = TrustedProxies::parse("10.0.0.0/8").unwrap();
        let long_chain = vec!["203.0.113.9"; MAX_FORWARDED_ENTRIES + 1].join(", ");
        for header in [
            "not-an-ip",
            "203.0.113.9, garbage",
            "203.0.113.9,, 10.0.0.2",
            "203.0.113.9,",
            "",
            "   ",
            "203.0.113.9:1234",
            "[2001:db8::1]",
            "unknown",
            long_chain.as_str(),
        ] {
            let resolved = trusted.resolve(ip("10.0.0.1"), &[Some(header)]);
            assert_eq!(resolved.client_ip, ip("10.0.0.1"), "header {header:?}");
            assert_eq!(resolved.peer_ip, ip("10.0.0.1"), "header {header:?}");
            assert!(resolved.malformed_forwarded_for, "header {header:?}");
        }
        // A non-text header line is malformed too.
        let resolved = trusted.resolve(ip("10.0.0.1"), &[None]);
        assert_eq!(resolved.client_ip, ip("10.0.0.1"));
        assert!(resolved.malformed_forwarded_for);
    }

    #[test]
    fn cidr_and_ipv6_trust() {
        let trusted = TrustedProxies::parse("2001:db8::/32, 192.0.2.0/24").unwrap();
        assert!(trusted.trusts(ip("2001:db8:1::1")));
        assert!(!trusted.trusts(ip("2001:db9::1")));
        assert!(trusted.trusts(ip("192.0.2.55")));
        assert!(!trusted.trusts(ip("192.0.3.55")));
        let resolved = trusted.resolve(ip("2001:db8::1"), &[Some("2001:db9::9, 2001:db8::2")]);
        assert_eq!(resolved.client_ip, ip("2001:db9::9"));
        // Host bits in a configured range are masked off.
        let trusted = TrustedProxies::parse("10.9.8.7/8").unwrap();
        assert!(trusted.trusts(ip("10.1.2.3")));
        // /0 trusts its whole family and only its family.
        let trusted = TrustedProxies::parse("0.0.0.0/0").unwrap();
        assert!(trusted.trusts(ip("203.0.113.9")));
        assert!(!trusted.trusts(ip("2001:db8::1")));
    }

    #[test]
    fn ipv4_mapped_peer_matches_ipv4_trust() {
        let trusted = TrustedProxies::parse("10.0.0.0/8").unwrap();
        let resolved = trusted.resolve(ip("::ffff:10.0.0.1"), &[Some("::ffff:203.0.113.9")]);
        assert_eq!(resolved.client_ip, ip("203.0.113.9"));
        assert_eq!(resolved.peer_ip, ip("10.0.0.1"));
        // A mapped range in the config is the IPv4 range too.
        let trusted = TrustedProxies::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(trusted.trusts(ip("10.1.2.3")));
        assert!(trusted.trusts(ip("::ffff:10.1.2.3")));
        assert!(!trusted.trusts(ip("11.1.2.3")));
    }

    #[test]
    fn malformed_trust_config_is_rejected() {
        for text in [
            "garbage",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "/8",
            "10.0.0.0/8, garbage",
            "10.0.0.1:8080",
        ] {
            assert!(TrustedProxies::parse(text).is_err(), "config {text:?}");
        }
        // Whitespace and empty entries between commas are fine.
        assert!(TrustedProxies::parse(" 10.0.0.0/8 , , 2001:db8::1 ").is_ok());
    }
}
