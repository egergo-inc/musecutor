//! Network state change detection for immediate reconnect.
//!
//! Polls the default-route interface address set; a change
//! (link up, address change, wake) signals the dial-out loop
//! to retry immediately instead of waiting out backoff.
//! Polling avoids a netlink dependency; interval is seconds.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

/// Current local addresses, best effort.
#[must_use]
pub fn local_addresses() -> HashSet<IpAddr> {
    let mut addresses = HashSet::new();
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
        // Connecting a UDP socket picks the default-route source
        // address without sending traffic.
        if socket.connect("1.1.1.1:53").is_ok()
            && let Ok(addr) = socket.local_addr()
        {
            addresses.insert(addr.ip());
        }
    }
    addresses
}

/// Watch for address-set changes, invoking `on_change`.
pub async fn watch<F: FnMut()>(mut on_change: F) {
    let mut previous = local_addresses();
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let current = local_addresses();
        if current != previous {
            previous = current;
            on_change();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::local_addresses;

    #[test]
    fn addresses_best_effort() {
        // May be empty offline; must not panic.
        let _ = local_addresses();
    }
}
