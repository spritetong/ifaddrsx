#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

#[cfg(not(windows))]
#[path = "unix.rs"]
mod platform;

pub use ipnetwork::IpNetwork;
pub use platform::*;
pub use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Extension trait providing utility methods for [`Ipv4Addr`].
pub trait Ipv4AddrExt {
    /// Checks if this IPv4 address is in the Shared Address Space for Carrier-Grade NAT
    /// (CGNAT, `100.64.0.0/10`, RFC 6598).
    fn is_cgnat(&self) -> bool;

    /// Synthesizes a 6to4 transition address (`2002::/16`, RFC 3056) from this IPv4 address.
    fn to_6to4_ipv6(&self) -> Ipv6Addr;
}

impl Ipv4AddrExt for Ipv4Addr {
    #[inline]
    fn is_cgnat(&self) -> bool {
        let octets = self.octets();
        octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127)
    }

    #[inline]
    fn to_6to4_ipv6(&self) -> Ipv6Addr {
        let octets = self.octets();
        Ipv6Addr::new(
            0x2002,
            u16::from_be_bytes([octets[0], octets[1]]),
            u16::from_be_bytes([octets[2], octets[3]]),
            0,
            0,
            0,
            0,
            0,
        )
    }
}

/// Extension trait providing utility methods for [`Ipv6Addr`].
pub trait Ipv6AddrExt {
    /// Checks if this IPv6 address matches the standard IEEE Modified EUI-64 SLAAC format (RFC 4291).
    fn is_eui64_slaac(&self) -> bool;

    /// Extracts the 48-bit MAC address from an IEEE Modified EUI-64 SLAAC IPv6 address (RFC 4291).
    fn mac_from_eui64_slaac(&self) -> Option<[u8; 6]>;

    /// Synthesizes an EUI-64 SLAAC IPv6 address from a /64 prefix and a 48-bit MAC address.
    fn from_mac_slaac(prefix_64: &Ipv6Addr, mac: &[u8; 6]) -> Ipv6Addr;

    /// Returns whether this IPv6 address is likely a temporary address (RFC 4941 / RFC 8981).
    fn is_rfc4941_temporary(&self) -> bool;

    /// Checks if this IPv6 address is a Link-Local unicast address (`fe80::/10`, RFC 4291).
    fn is_link_local_ipv6(&self) -> bool;

    /// Checks if this IPv6 address is a Unique Local Address (ULA, `fc00::/7`, RFC 4193).
    fn is_unique_local_ipv6(&self) -> bool;

    /// Checks if this IPv6 address is a Global Unicast Address (GUA, `2000::/3`, RFC 3587 & RFC 4291).
    fn is_global_unicast_ipv6(&self) -> bool;

    /// Checks if this IPv6 address is a documentation address (`2001:db8::/32`, RFC 3849).
    fn is_documentation_ipv6(&self) -> bool;

    /// Checks if this IPv6 address is a 6to4 transition address (`2002::/16`, RFC 3056),
    /// and extracts the embedded IPv4 address.
    fn to_6to4_ipv4(&self) -> Option<Ipv4Addr>;

    /// Checks if this IPv6 address is a Teredo transition address (`2001:0::/32`, RFC 4380),
    /// and extracts the mapped client external IPv4 address and UDP port.
    fn teredo_client_info(&self) -> Option<(Ipv4Addr, u16)>;
}

impl Ipv6AddrExt for Ipv6Addr {
    #[inline]
    fn is_eui64_slaac(&self) -> bool {
        let octets = self.octets();
        octets[11] == 0xff && octets[12] == 0xfe
    }

    #[inline]
    fn mac_from_eui64_slaac(&self) -> Option<[u8; 6]> {
        if !self.is_eui64_slaac() {
            return None;
        }
        let octets = self.octets();
        Some([
            octets[8] ^ 0x02,
            octets[9],
            octets[10],
            octets[13],
            octets[14],
            octets[15],
        ])
    }

    #[inline]
    fn from_mac_slaac(prefix_64: &Ipv6Addr, mac: &[u8; 6]) -> Ipv6Addr {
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

    #[inline]
    fn is_rfc4941_temporary(&self) -> bool {
        let octets = self.octets();
        let u_bit_is_zero = (octets[8] & 0x02) == 0;
        let is_eui64 = octets[11] == 0xff && octets[12] == 0xfe;
        let is_low_suffix = octets[8..14] == [0, 0, 0, 0, 0, 0];

        u_bit_is_zero && !is_eui64 && !is_low_suffix
    }

    #[inline]
    fn is_link_local_ipv6(&self) -> bool {
        (self.segments()[0] & 0xffc0) == 0xfe80
    }

    #[inline]
    fn is_unique_local_ipv6(&self) -> bool {
        (self.segments()[0] & 0xfe00) == 0xfc00
    }

    #[inline]
    fn is_global_unicast_ipv6(&self) -> bool {
        (self.segments()[0] & 0xe000) == 0x2000
    }

    #[inline]
    fn is_documentation_ipv6(&self) -> bool {
        let seg = self.segments();
        seg[0] == 0x2001 && seg[1] == 0x0db8
    }

    #[inline]
    fn to_6to4_ipv4(&self) -> Option<Ipv4Addr> {
        let octets = self.octets();
        if octets[0] == 0x20 && octets[1] == 0x02 {
            Some(Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]))
        } else {
            None
        }
    }

    #[inline]
    fn teredo_client_info(&self) -> Option<(Ipv4Addr, u16)> {
        let octets = self.octets();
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
        self.ipv6_addrs().filter(|ip| ip.is_global_unicast_ipv6())
    }

    /// Returns an iterator over all Link-Local IPv6 addresses (`fe80::/10`).
    pub fn link_local_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ipv6_addrs().filter(|ip| ip.is_link_local_ipv6())
    }

    /// Returns an iterator over all Carrier-Grade NAT IPv4 addresses (`100.64.0.0/10`, RFC 6598).
    pub fn cgnat_ipv4_addrs(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.ipv4_addrs().filter(|ip| ip.is_cgnat())
    }

    /// Returns an iterator over all likely temporary IPv6 addresses (RFC 4941 / RFC 8981).
    pub fn temporary_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ipv6_addrs().filter(|ip| ip.is_rfc4941_temporary())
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
        assert!(eui64_ip.is_eui64_slaac());

        // Random privacy / temporary address
        let random_ip: Ipv6Addr = "fe80::1234:5678:9abc:def0".parse().unwrap();
        assert!(!random_ip.is_eui64_slaac());

        let loopback = Ipv6Addr::LOCALHOST;
        assert!(!loopback.is_eui64_slaac());
    }

    #[test]
    fn test_is_rfc4941_temporary() {
        // Temporary address has u_bit == 0 (e.g. 0x10, bit 1 is 0), not eui64, not low suffix
        let temp_ip: Ipv6Addr = "2400:3200::1034:5678:9abc:def0".parse().unwrap();
        assert!(temp_ip.is_rfc4941_temporary());

        // EUI-64 address has 0xff 0xfe
        let eui64_ip: Ipv6Addr = "fe80::21a:2bff:fe3c:4d5e".parse().unwrap();
        assert!(!eui64_ip.is_rfc4941_temporary());

        // Low suffix static/DHCPv6 address (e.g. ::1, ::50)
        let static_ip: Ipv6Addr = "2400:3200::1".parse().unwrap();
        assert!(!static_ip.is_rfc4941_temporary());

        let static_ip_50: Ipv6Addr = "2400:3200::50".parse().unwrap();
        assert!(!static_ip_50.is_rfc4941_temporary());
    }

    #[test]
    fn test_is_cgnat() {
        assert!("100.64.0.1".parse::<Ipv4Addr>().unwrap().is_cgnat());
        assert!("100.100.50.1".parse::<Ipv4Addr>().unwrap().is_cgnat());
        assert!("100.127.255.254".parse::<Ipv4Addr>().unwrap().is_cgnat());

        // Boundaries outside 100.64.0.0/10
        assert!(!"100.63.255.255".parse::<Ipv4Addr>().unwrap().is_cgnat());
        assert!(!"100.128.0.0".parse::<Ipv4Addr>().unwrap().is_cgnat());
        assert!(!"192.168.1.1".parse::<Ipv4Addr>().unwrap().is_cgnat());
        assert!(!"10.0.0.1".parse::<Ipv4Addr>().unwrap().is_cgnat());
    }

    #[test]
    fn test_eui64_slaac_mac_roundtrip() {
        let mac = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        let prefix: Ipv6Addr = "fe80::".parse().unwrap();
        let ip = Ipv6Addr::from_mac_slaac(&prefix, &mac);
        assert_eq!(ip, "fe80::21a:2bff:fe3c:4d5e".parse::<Ipv6Addr>().unwrap());
        assert!(ip.is_eui64_slaac());

        let extracted = ip.mac_from_eui64_slaac();
        assert_eq!(extracted, Some(mac));

        // Non-eui64 should return None
        let non_eui64: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(non_eui64.mac_from_eui64_slaac(), None);
    }

    #[test]
    fn test_ipv6_scope_classification() {
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(link_local.is_link_local_ipv6());
        assert!(!link_local.is_global_unicast_ipv6());
        assert!(!link_local.is_unique_local_ipv6());

        let ula: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap();
        assert!(ula.is_unique_local_ipv6());
        assert!(!ula.is_link_local_ipv6());
        assert!(!ula.is_global_unicast_ipv6());

        let global: Ipv6Addr = "2400:3200::1".parse().unwrap();
        assert!(global.is_global_unicast_ipv6());
        assert!(!global.is_link_local_ipv6());
        assert!(!global.is_unique_local_ipv6());

        let doc: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(doc.is_documentation_ipv6());
    }

    #[test]
    fn test_transition_mechanisms() {
        let ip_6to4: Ipv6Addr = "2002:c0a8:101::1".parse().unwrap();
        assert_eq!(ip_6to4.to_6to4_ipv4(), Some(Ipv4Addr::new(192, 168, 1, 1)));

        let non_6to4: Ipv6Addr = "2001::1".parse().unwrap();
        assert_eq!(non_6to4.to_6to4_ipv4(), None);

        // Teredo: 2001:0000:server:flags:port(XOR 0xFFFF):client(XOR 0xFFFFFFFF)
        // Client IP 192.0.2.45 XOR 0xFF -> 63.255.253.210 -> 3f ff fd d2
        // Client port 40000 XOR 0xFFFF -> 25535 -> 63 bf
        let teredo: Ipv6Addr = "2001:0000:4136:e378:9c40:63bf:3fff:fdd2".parse().unwrap();
        let info = teredo.teredo_client_info();
        assert_eq!(info, Some((Ipv4Addr::new(192, 0, 2, 45), 40000)));
    }

    #[test]
    fn test_interface_helpers() {
        let mut iface = Interface::default();
        iface.ips.push("192.168.1.100/24".parse().unwrap());
        iface.ips.push("100.64.1.2/10".parse().unwrap());
        iface.ips.push("fe80::1/64".parse().unwrap());
        iface.ips.push("2400:3200::1/64".parse().unwrap());
        iface
            .ips
            .push("2400:3200::1034:5678:9abc:def0/64".parse().unwrap());

        let v4s: Vec<_> = iface.ipv4_addrs().collect();
        assert_eq!(
            v4s,
            vec![
                Ipv4Addr::new(192, 168, 1, 100),
                Ipv4Addr::new(100, 64, 1, 2)
            ]
        );

        let cgnat_v4s: Vec<_> = iface.cgnat_ipv4_addrs().collect();
        assert_eq!(cgnat_v4s, vec![Ipv4Addr::new(100, 64, 1, 2)]);

        let v6s: Vec<_> = iface.ipv6_addrs().collect();
        assert_eq!(v6s.len(), 3);

        let globals: Vec<_> = iface.global_ipv6_addrs().collect();
        assert_eq!(globals.len(), 2);

        let temps: Vec<_> = iface.temporary_ipv6_addrs().collect();
        assert_eq!(
            temps,
            vec!["2400:3200::1034:5678:9abc:def0"
                .parse::<Ipv6Addr>()
                .unwrap()]
        );

        let link_locals: Vec<_> = iface.link_local_ipv6_addrs().collect();
        assert_eq!(link_locals, vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]);
    }

    #[test]
    fn test_extension_traits() {
        let v4: Ipv4Addr = "100.64.1.1".parse().unwrap();
        assert!(v4.is_cgnat());
        assert_eq!(
            v4.to_6to4_ipv6(),
            "2002:6440:101::".parse::<Ipv6Addr>().unwrap()
        );

        let v6: Ipv6Addr = "fe80::21a:2bff:fe3c:4d5e".parse().unwrap();
        assert!(v6.is_eui64_slaac());
        assert_eq!(
            v6.mac_from_eui64_slaac(),
            Some([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
        );
        assert!(v6.is_link_local_ipv6());
        assert!(!v6.is_global_unicast_ipv6());
        assert!(!v6.is_unique_local_ipv6());
        assert!(!v6.is_rfc4941_temporary());
    }
}
