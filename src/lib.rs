#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

#[cfg(not(windows))]
#[path = "unix.rs"]
mod platform;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use ipnetwork::IpNetwork;
pub use platform::*;

/// Checks if an IPv6 address matches the standard IEEE Modified EUI-64 SLAAC format.
///
/// According to RFC 4291, a 64-bit EUI-64 Interface Identifier has 0xFF and 0xFE inserted
/// at bytes 3 and 4 of the IID (which correspond to octets 11 and 12 of the 16-byte IPv6 address).
#[inline]
pub fn is_eui64_slaac(ip: &Ipv6Addr) -> bool {
    let octets = ip.octets();
    octets[11] == 0xff && octets[12] == 0xfe
}

/// Extracts the 48-bit MAC address from an IEEE Modified EUI-64 SLAAC IPv6 address.
///
/// According to RFC 4291, this inverts the universal/local bit (bit 1 of octet 8)
/// and removes the inserted 0xFF and 0xFE octets at indices 11 and 12.
pub fn mac_from_eui64_slaac(ip: &Ipv6Addr) -> Option<[u8; 6]> {
    if !is_eui64_slaac(ip) {
        return None;
    }
    let octets = ip.octets();
    Some([
        octets[8] ^ 0x02,
        octets[9],
        octets[10],
        octets[13],
        octets[14],
        octets[15],
    ])
}

/// Generates an EUI-64 SLAAC IPv6 address from a /64 prefix and a 48-bit MAC address.
pub fn eui64_slaac_from_mac(prefix_64: &Ipv6Addr, mac: &[u8; 6]) -> Ipv6Addr {
    let p = prefix_64.octets();
    Ipv6Addr::new(
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
        u16::from_be_bytes([p[4], p[5]]),
        u16::from_be_bytes([p[6], p[7]]),
        u16::from_be_bytes([mac[0] ^ 0x02, mac[1]]),
        u16::from_be_bytes([mac[2], 0xff]),
        u16::from_be_bytes([0xfe, mac[3]]),
        u16::from_be_bytes([mac[4], mac[5]]),
    )
}

/// Checks if an IPv6 address is a Link-Local unicast address (`fe80::/10`, RFC 4291).
///
/// Link-local addresses are only valid for communications within the local network link.
#[inline]
pub fn is_link_local_ipv6(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Checks if an IPv6 address is a Unique Local Address (ULA, `fc00::/7`, RFC 4193).
///
/// These addresses are routable only inside a private network/organization.
#[inline]
pub fn is_unique_local_ipv6(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Checks if an IPv6 address is a Global Unicast Address (GUA, `2000::/3`, RFC 3587 & RFC 4291).
///
/// These are publicly routable addresses across the Internet.
#[inline]
pub fn is_global_unicast_ipv6(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

/// Checks if an IPv6 address is a documentation address (`2001:db8::/32`, RFC 3849).
#[inline]
pub fn is_documentation_ipv6(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0x2001 && seg[1] == 0x0db8
}

/// Checks if an IPv6 address is a 6to4 transition address (`2002::/16`, RFC 3056),
/// and extracts the embedded IPv4 address.
pub fn to_6to4_ipv4(ip: &Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    if octets[0] == 0x20 && octets[1] == 0x02 {
        Some(Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]))
    } else {
        None
    }
}

/// Checks if an IPv6 address is a Teredo transition address (`2001:0::/32`, RFC 4380),
/// and extracts the mapped client external IPv4 address and UDP port.
pub fn teredo_client_info(ip: &Ipv6Addr) -> Option<(Ipv4Addr, u16)> {
    let octets = ip.octets();
    if octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x00 && octets[3] == 0x00 {
        let port = u16::from_be_bytes([octets[10], octets[11]]) ^ 0xffff;
        let ipv4 = Ipv4Addr::new(
            octets[12] ^ 0xff,
            octets[13] ^ 0xff,
            octets[14] ^ 0xff,
            octets[15] ^ 0xff,
        );
        Some((ipv4, port))
    } else {
        None
    }
}

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct IfFlags: u32 {
        /// The interface is running.
        const UP          = 1 << 0;
        /// Support broadcast.
        const BROADCAST   = 1 << 1;
        /// Support multicast.
        const MULTICAST   = 1 << 2;
        /// Support IPv4.
        const IPV4        = 1 << 3;
        /// Support IPv6.
        const IPV6        = 1 << 4;
        /// Interface is a loopback interface.
        const LOOPBACK    = 1 << 5;
        /// Interface is a point-to-point link.
        const PPP         = 1 << 6;
        /// TUN device (no Ethernet headers)
        const TUN         = 1 << 7;
        /// TAP device
        const TAP         = 1 << 8;
    }
}

#[derive(Clone, Debug, Default)]
pub struct Interface {
    /// The name of the interface.
    pub name: String,
    /// On Windows, the friendly name; on other platforms, the same as `name`.
    friendly_name: Option<String>,
    /// The interface index.
    pub index: usize,
    /// (Windows Only) The interface index of IPv6.
    pub ipv6_index: usize,
    /// The interface flags.
    pub flags: IfFlags,
    /// The network IP address of the interface.
    pub ips: Vec<IpNetwork>,
    /// The MAC address.
    pub mac_addr: Option<[u8; 6]>,
}

impl Interface {
    /// On Windows, returns the friendly name; on other platforms, returns `name`.
    pub fn friendly_name(&self) -> &str {
        self.friendly_name.as_ref().unwrap_or(&self.name)
    }

    /// Check if this interface is up / running.
    #[inline]
    pub fn is_up(&self) -> bool {
        self.flags.contains(IfFlags::UP)
    }

    /// Check if this is a loopback interface.
    #[inline]
    pub fn is_loopback(&self) -> bool {
        self.flags.contains(IfFlags::LOOPBACK)
    }

    /// Returns an iterator over all IPv4 addresses assigned to this interface.
    pub fn ipv4_addrs(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.ips.iter().filter_map(|ip| match ip.ip() {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
    }

    /// Returns an iterator over all IPv6 addresses assigned to this interface.
    pub fn ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ips.iter().filter_map(|ip| match ip.ip() {
            IpAddr::V6(v6) => Some(v6),
            _ => None,
        })
    }

    /// Returns an iterator over all global routable IPv6 addresses (`2000::/3`).
    pub fn global_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ipv6_addrs().filter(is_global_unicast_ipv6)
    }

    /// Returns an iterator over all Link-Local IPv6 addresses (`fe80::/10`).
    pub fn link_local_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ipv6_addrs().filter(is_link_local_ipv6)
    }
}

////////////////////////////////////////////////////////////////////////////////

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_interfaces() {
        println!("{:#?}", get_interfaces(false));
        println!("{:#?}", get_ifaddrs(true));
    }

    #[test]
    fn test_is_eui64_slaac() {
        // fe80::21a:2bff:fe3c:4d5e is EUI-64 SLAAC
        let eui64_ip: Ipv6Addr = "fe80::21a:2bff:fe3c:4d5e".parse().unwrap();
        assert!(is_eui64_slaac(&eui64_ip));

        // Random privacy / temporary address
        let random_ip: Ipv6Addr = "fe80::1234:5678:9abc:def0".parse().unwrap();
        assert!(!is_eui64_slaac(&random_ip));

        let loopback = Ipv6Addr::LOCALHOST;
        assert!(!is_eui64_slaac(&loopback));
    }

    #[test]
    fn test_eui64_slaac_mac_roundtrip() {
        let mac = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        let prefix: Ipv6Addr = "fe80::".parse().unwrap();
        let ip = eui64_slaac_from_mac(&prefix, &mac);
        assert_eq!(ip, "fe80::21a:2bff:fe3c:4d5e".parse::<Ipv6Addr>().unwrap());
        assert!(is_eui64_slaac(&ip));

        let extracted = mac_from_eui64_slaac(&ip);
        assert_eq!(extracted, Some(mac));

        // Non-eui64 should return None
        let non_eui64: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(mac_from_eui64_slaac(&non_eui64), None);
    }

    #[test]
    fn test_ipv6_scope_classification() {
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(is_link_local_ipv6(&link_local));
        assert!(!is_global_unicast_ipv6(&link_local));
        assert!(!is_unique_local_ipv6(&link_local));

        let ula: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap();
        assert!(is_unique_local_ipv6(&ula));
        assert!(!is_link_local_ipv6(&ula));
        assert!(!is_global_unicast_ipv6(&ula));

        let global: Ipv6Addr = "2400:3200::1".parse().unwrap();
        assert!(is_global_unicast_ipv6(&global));
        assert!(!is_link_local_ipv6(&global));
        assert!(!is_unique_local_ipv6(&global));

        let doc: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(is_documentation_ipv6(&doc));
    }

    #[test]
    fn test_transition_mechanisms() {
        let ip_6to4: Ipv6Addr = "2002:c0a8:101::1".parse().unwrap();
        assert_eq!(to_6to4_ipv4(&ip_6to4), Some(Ipv4Addr::new(192, 168, 1, 1)));

        let non_6to4: Ipv6Addr = "2001::1".parse().unwrap();
        assert_eq!(to_6to4_ipv4(&non_6to4), None);

        // Teredo: 2001:0000:server:flags:port(XOR 0xFFFF):client(XOR 0xFFFFFFFF)
        // Client IP 192.0.2.45 XOR 0xFF -> 63.255.253.210 -> 3f ff fd d2
        // Client port 40000 XOR 0xFFFF -> 25535 -> 63 bf
        let teredo: Ipv6Addr = "2001:0000:4136:e378:9c40:63bf:3fff:fdd2".parse().unwrap();
        let info = teredo_client_info(&teredo);
        assert_eq!(info, Some((Ipv4Addr::new(192, 0, 2, 45), 40000)));
    }

    #[test]
    fn test_interface_helpers() {
        let mut iface = Interface::default();
        iface.ips.push("192.168.1.100/24".parse().unwrap());
        iface.ips.push("fe80::1/64".parse().unwrap());
        iface.ips.push("2400:3200::1/64".parse().unwrap());

        let v4s: Vec<_> = iface.ipv4_addrs().collect();
        assert_eq!(v4s, vec![Ipv4Addr::new(192, 168, 1, 100)]);

        let v6s: Vec<_> = iface.ipv6_addrs().collect();
        assert_eq!(v6s.len(), 2);

        let globals: Vec<_> = iface.global_ipv6_addrs().collect();
        assert_eq!(globals, vec!["2400:3200::1".parse::<Ipv6Addr>().unwrap()]);

        let link_locals: Vec<_> = iface.link_local_ipv6_addrs().collect();
        assert_eq!(link_locals, vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]);
    }
}
