// Copyright 2022-2026 Sprite Tong (<spritetong@gmail.com>)
//
// Licensed under the MIT License.
// <https://github.com/spritetong/ifaddrsx>
// SPDX-License-Identifier: MIT

pub use std::net::{Ipv4Addr, Ipv6Addr};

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
