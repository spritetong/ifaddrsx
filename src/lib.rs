// Copyright 2022-2026 Sprite Tong (<spritetong@gmail.com>)
//
// Licensed under the MIT License.
// <https://github.com/spritetong/ifaddrsx>
// SPDX-License-Identifier: MIT

#![doc = include_str!("../README.md")]

mod ipaddr;

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

#[cfg(not(windows))]
#[path = "unix.rs"]
mod platform;

pub use crate::ipaddr::{Ipv4AddrExt, Ipv6AddrExt};
pub use crate::platform::*;
pub use ipnetwork::IpNetwork;
pub use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, DerefMut};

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

bitflags::bitflags! {
    /// Address-specific status and configuration flags.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct AddrFlags: u32 {
        /// Address is preferred and can be used for outgoing connections.
        const PREFERRED     = 1 << 0;
        /// Address is deprecated (valid lifetime > 0, but preferred lifetime == 0).
        const DEPRECATED    = 1 << 1;
        /// RFC 4941 / RFC 8981 temporary privacy address.
        const TEMPORARY     = 1 << 2;
        /// Static / permanent configured address.
        const PERMANENT     = 1 << 3;
        /// Duplicate Address Detection in progress (Tentative).
        const TENTATIVE     = 1 << 4;
        /// Duplicate address detected (DAD failed).
        const DUPLICATE     = 1 << 5;
        /// Dynamic allocation (SLAAC / DHCP).
        const DYNAMIC       = 1 << 6;
    }
}

/// Duplicate Address Detection (DAD) state of an IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum DadState {
    #[default]
    Unknown,
    Preferred,
    Deprecated,
    Tentative,
    Duplicate,
}

/// Network IP address of an interface with system-level status and flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfAddr {
    /// The underlying IP network address (IP and prefix length).
    pub addr: IpNetwork,
    /// Address-specific state flags.
    pub flags: AddrFlags,
    /// Duplicate Address Detection (DAD) state.
    pub dad_state: DadState,
    /// Preferred lifetime remaining in seconds, if available.
    pub preferred_lifetime: Option<u32>,
    /// Valid lifetime remaining in seconds, if available.
    pub valid_lifetime: Option<u32>,
}

impl IfAddr {
    /// Create a new `IfAddr` with default preferred flags and unknown lifetime.
    pub fn new(addr: IpNetwork) -> Self {
        Self {
            addr,
            flags: AddrFlags::PREFERRED,
            dad_state: DadState::Preferred,
            preferred_lifetime: None,
            valid_lifetime: None,
        }
    }

    /// Check if this address is preferred (active, not deprecated, not tentative/duplicate).
    #[inline]
    pub fn is_preferred(&self) -> bool {
        self.flags.contains(AddrFlags::PREFERRED)
            && !self.flags.contains(AddrFlags::DEPRECATED)
            && self.dad_state != DadState::Deprecated
            && self.preferred_lifetime.is_none_or(|lft| lft > 0)
    }

    /// Check if this address is deprecated (valid lifetime remaining, but preferred lifetime == 0).
    #[inline]
    pub fn is_deprecated(&self) -> bool {
        self.flags.contains(AddrFlags::DEPRECATED)
            || self.dad_state == DadState::Deprecated
            || self.preferred_lifetime == Some(0)
    }

    /// Check if this address is a temporary / privacy address.
    #[inline]
    pub fn is_temporary(&self) -> bool {
        self.flags.contains(AddrFlags::TEMPORARY)
    }
}

impl From<IpNetwork> for IfAddr {
    fn from(addr: IpNetwork) -> Self {
        Self::new(addr)
    }
}

impl Deref for IfAddr {
    type Target = IpNetwork;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.addr
    }
}

impl DerefMut for IfAddr {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.addr
    }
}

impl std::fmt::Display for IfAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.addr)
    }
}

impl std::str::FromStr for IfAddr {
    type Err = ipnetwork::IpNetworkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let net: IpNetwork = s.parse()?;
        Ok(Self::new(net))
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
    pub ips: Vec<IfAddr>,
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

    /// Returns an iterator over all preferred IPv6 addresses (excluding deprecated, tentative, and duplicate).
    pub fn preferred_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ips.iter().filter_map(|addr| match addr.ip() {
            IpAddr::V6(v6) if addr.is_preferred() => Some(v6),
            _ => None,
        })
    }

    /// Returns an iterator over all global routable IPv6 addresses (`2000::/3`).
    pub fn global_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ipv6_addrs().filter(|ip| ip.is_global_unicast_ipv6())
    }

    /// Returns an iterator over all preferred global routable IPv6 addresses (`2000::/3`),
    /// filtering out deprecated addresses.
    pub fn preferred_global_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.preferred_ipv6_addrs()
            .filter(|ip| ip.is_global_unicast_ipv6())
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
        self.ips.iter().filter_map(|addr| match addr.ip() {
            IpAddr::V6(v6) if addr.is_temporary() || v6.is_rfc4941_temporary() => Some(v6),
            _ => None,
        })
    }

    /// Returns an iterator over all active, preferred temporary IPv6 addresses.
    pub fn active_temporary_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.ips.iter().filter_map(|addr| match addr.ip() {
            IpAddr::V6(v6) if addr.is_preferred() && addr.is_temporary() => Some(v6),
            _ => None,
        })
    }

    /// Sort interface IP addresses in place so the freshest, most preferred,
    /// and non-temporary addresses appear first.
    ///
    /// Ordering priority (descending):
    /// 1. Preferred status (`is_preferred()`)
    /// 2. Remaining `preferred_lifetime`
    /// 3. Remaining `valid_lifetime`
    /// 4. Non-temporary (`!is_temporary()`) before temporary
    pub fn sort_ips(&mut self) {
        self.ips.sort_by(|a, b| {
            b.is_preferred()
                .cmp(&a.is_preferred())
                .then_with(|| b.preferred_lifetime.cmp(&a.preferred_lifetime))
                .then_with(|| b.valid_lifetime.cmp(&a.valid_lifetime))
                .then_with(|| a.is_temporary().cmp(&b.is_temporary()))
        });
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

    #[test]
    fn test_ifaddr_flags_and_states() {
        let net: IpNetwork = "2400:3200::1/64".parse().unwrap();
        let mut addr = IfAddr::new(net);

        // Default is preferred
        assert!(addr.is_preferred());
        assert!(!addr.is_deprecated());
        assert_eq!(addr.ip(), "2400:3200::1".parse::<IpAddr>().unwrap());
        assert_eq!(addr.prefix(), 64);

        // Mark as deprecated via flags
        addr.flags.insert(AddrFlags::DEPRECATED);
        addr.flags.remove(AddrFlags::PREFERRED);
        assert!(!addr.is_preferred());
        assert!(addr.is_deprecated());

        // Deprecated via preferred_lifetime == 0
        let mut addr2 = IfAddr::new(net);
        addr2.preferred_lifetime = Some(0);
        addr2.valid_lifetime = Some(3600);
        assert!(!addr2.is_preferred());
        assert!(addr2.is_deprecated());

        // Deprecated via DadState
        let mut addr3 = IfAddr::new(net);
        addr3.dad_state = DadState::Deprecated;
        assert!(!addr3.is_preferred());
        assert!(addr3.is_deprecated());

        // Temporary flag
        let mut addr_temp = IfAddr::new(net);
        addr_temp.flags.insert(AddrFlags::TEMPORARY);
        assert!(addr_temp.is_temporary());
    }

    #[test]
    fn test_preferred_and_deprecated_filtering() {
        let mut iface = Interface::default();

        // 1. Active GUA address (preferred)
        let mut active_gua = IfAddr::new("2400:3200::1/64".parse().unwrap());
        active_gua.flags = AddrFlags::PREFERRED;
        active_gua.dad_state = DadState::Preferred;
        active_gua.preferred_lifetime = Some(3600);
        active_gua.valid_lifetime = Some(7200);
        iface.ips.push(active_gua);

        // 2. Deprecated old GUA address (still on interface!)
        let mut deprecated_gua = IfAddr::new("2400:3200::dead:1/64".parse().unwrap());
        deprecated_gua.flags = AddrFlags::DEPRECATED;
        deprecated_gua.dad_state = DadState::Deprecated;
        deprecated_gua.preferred_lifetime = Some(0);
        deprecated_gua.valid_lifetime = Some(1800);
        iface.ips.push(deprecated_gua);

        // 3. Active Temporary GUA address (RFC 4941)
        let mut temp_gua = IfAddr::new("2400:3200::1034:5678:9abc:def0/64".parse().unwrap());
        temp_gua.flags = AddrFlags::PREFERRED | AddrFlags::TEMPORARY;
        temp_gua.dad_state = DadState::Preferred;
        temp_gua.preferred_lifetime = Some(1800);
        temp_gua.valid_lifetime = Some(3600);
        iface.ips.push(temp_gua);

        // 4. Link-Local address
        let link_local = IfAddr::new("fe80::1/64".parse().unwrap());
        iface.ips.push(link_local);

        // All global addresses include the deprecated one
        let all_globals: Vec<_> = iface.global_ipv6_addrs().collect();
        assert_eq!(all_globals.len(), 3);

        // Preferred global addresses EXCLUDE the deprecated one!
        let preferred_globals: Vec<_> = iface.preferred_global_ipv6_addrs().collect();
        assert_eq!(preferred_globals.len(), 2);
        assert!(preferred_globals.contains(&"2400:3200::1".parse::<Ipv6Addr>().unwrap()));
        assert!(preferred_globals.contains(
            &"2400:3200::1034:5678:9abc:def0"
                .parse::<Ipv6Addr>()
                .unwrap()
        ));
        assert!(!preferred_globals.contains(&"2400:3200::dead:1".parse::<Ipv6Addr>().unwrap()));

        // Active temporary IPv6 addresses
        let active_temps: Vec<_> = iface.active_temporary_ipv6_addrs().collect();
        assert_eq!(
            active_temps,
            vec!["2400:3200::1034:5678:9abc:def0"
                .parse::<Ipv6Addr>()
                .unwrap()]
        );
    }

    #[test]
    fn test_sort_ips_by_status_lifetime_and_stability() {
        let mut iface = Interface::default();

        let mut old_link =
            IfAddr::new("2409:8a20:893:9410:e1b2:bae0:b7e2:8f99/64".parse().unwrap());
        old_link.flags = AddrFlags::PREFERRED;
        old_link.dad_state = DadState::Preferred;
        old_link.preferred_lifetime = Some(2052);
        old_link.valid_lifetime = Some(4752);

        let mut old_temp = IfAddr::new("2409:8a20:893:9410:b81c:f53d:5993:d3d/64".parse().unwrap());
        old_temp.flags = AddrFlags::PREFERRED | AddrFlags::TEMPORARY;
        old_temp.dad_state = DadState::Preferred;
        old_temp.preferred_lifetime = Some(2052);
        old_temp.valid_lifetime = Some(4752);

        let mut new_temp = IfAddr::new("2409:8a20:890:35d0:b81c:f53d:5993:d3d/64".parse().unwrap());
        new_temp.flags = AddrFlags::PREFERRED | AddrFlags::TEMPORARY;
        new_temp.dad_state = DadState::Preferred;
        new_temp.preferred_lifetime = Some(2663);
        new_temp.valid_lifetime = Some(5363);

        let mut new_link = IfAddr::new("2409:8a20:890:35d0:d8c1:5a87:b53:6219/64".parse().unwrap());
        new_link.flags = AddrFlags::PREFERRED;
        new_link.dad_state = DadState::Preferred;
        new_link.preferred_lifetime = Some(2663);
        new_link.valid_lifetime = Some(5363);

        let mut deprecated = IfAddr::new("2409:8a20:893:9410::dead/64".parse().unwrap());
        deprecated.flags = AddrFlags::DEPRECATED;
        deprecated.dad_state = DadState::Deprecated;
        deprecated.preferred_lifetime = Some(0);
        deprecated.valid_lifetime = Some(9999);

        iface.ips = vec![deprecated, old_link, old_temp, new_temp, new_link];
        iface.sort_ips();

        let ordered: Vec<IpAddr> = iface.ips.iter().map(|a| a.ip()).collect();
        assert_eq!(
            ordered,
            vec![
                "2409:8a20:890:35d0:d8c1:5a87:b53:6219"
                    .parse::<IpAddr>()
                    .unwrap(),
                "2409:8a20:890:35d0:b81c:f53d:5993:d3d"
                    .parse::<IpAddr>()
                    .unwrap(),
                "2409:8a20:893:9410:e1b2:bae0:b7e2:8f99"
                    .parse::<IpAddr>()
                    .unwrap(),
                "2409:8a20:893:9410:b81c:f53d:5993:d3d"
                    .parse::<IpAddr>()
                    .unwrap(),
                "2409:8a20:893:9410::dead".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
