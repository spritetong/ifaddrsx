use ipnetwork::IpNetwork;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{IfFlags, Interface};

struct IfaddrsGuard(*mut libc::ifaddrs);

impl Drop for IfaddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

/// Safely extract an IPv4 netmask from `ifa_netmask`.
///
/// Handles truncated `sa_len` and uninitialized `sa_family` on BSD/Darwin platforms.
unsafe fn extract_ipv4_netmask(mask_ptr: *const libc::sockaddr) -> Ipv4Addr {
    if mask_ptr.is_null() {
        return Ipv4Addr::BROADCAST;
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "watchos",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let sa_len = (*mask_ptr).sa_len as usize;
        // sockaddr_in header before sin_addr is 4 bytes (sa_len, sa_family, sin_port).
        if sa_len <= 4 {
            return Ipv4Addr::BROADCAST;
        }
        let mut addr_bytes = [0u8; 4];
        let available = (sa_len - 4).min(4);
        let src = (mask_ptr as *const u8).add(4);
        std::ptr::copy_nonoverlapping(src, addr_bytes.as_mut_ptr(), available);
        Ipv4Addr::from(addr_bytes)
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "watchos",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let sin = &*(mask_ptr as *const libc::sockaddr_in);
        Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))
    }
}

/// Safely extract an IPv6 netmask from `ifa_netmask`.
///
/// Handles truncated `sa_len` and uninitialized `sa_family` on BSD/Darwin platforms.
unsafe fn extract_ipv6_netmask(mask_ptr: *const libc::sockaddr) -> Ipv6Addr {
    if mask_ptr.is_null() {
        return Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        );
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "watchos",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let sa_len = (*mask_ptr).sa_len as usize;
        // sockaddr_in6 header before sin6_addr is 8 bytes (sin6_len, sin6_family, sin6_port, sin6_flowinfo).
        if sa_len <= 8 {
            return Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            );
        }
        let mut addr_bytes = [0u8; 16];
        let available = (sa_len - 8).min(16);
        let src = (mask_ptr as *const u8).add(8);
        std::ptr::copy_nonoverlapping(src, addr_bytes.as_mut_ptr(), available);
        Ipv6Addr::from(addr_bytes)
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "watchos",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let sin6 = &*(mask_ptr as *const libc::sockaddr_in6);
        Ipv6Addr::from(sin6.sin6_addr.s6_addr)
    }
}

/// Extract MAC address from link-layer sockaddr.
#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe fn extract_mac_addr(addr_ptr: *const libc::sockaddr) -> Option<[u8; 6]> {
    if (*addr_ptr).sa_family as libc::c_int == libc::AF_PACKET {
        let sll = &*(addr_ptr as *const libc::sockaddr_ll);
        if sll.sll_halen == 6 {
            let mac: [u8; 6] = sll.sll_addr[..6].try_into().ok()?;
            if !mac.iter().all(|&x| x == 0) {
                return Some(mac);
            }
        }
    }
    None
}

/// Extract MAC address from link-layer sockaddr.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "watchos",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
unsafe fn extract_mac_addr(addr_ptr: *const libc::sockaddr) -> Option<[u8; 6]> {
    if (*addr_ptr).sa_family as libc::c_int == libc::AF_LINK {
        let sdl = &*(addr_ptr as *const libc::sockaddr_dl);
        let nlen = sdl.sdl_nlen as usize;
        let alen = sdl.sdl_alen as usize;
        if alen == 6 {
            let max_len = sdl.sdl_data.len();
            if nlen + 6 <= max_len {
                let data_ptr = sdl.sdl_data.as_ptr() as *const u8;
                let mut mac = [0u8; 6];
                std::ptr::copy_nonoverlapping(data_ptr.add(nlen), mac.as_mut_ptr(), 6);
                if !mac.iter().all(|&x| x == 0) {
                    return Some(mac);
                }
            }
        }
    }
    None
}

/// Fallback for other Unix-like systems where link-layer extraction is unsupported.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "watchos",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
unsafe fn extract_mac_addr(_addr_ptr: *const libc::sockaddr) -> Option<[u8; 6]> {
    None
}

/// Get all network interfaces.
///
/// `only_up` controls whether only up interfaces are returned.
pub fn get_interfaces(only_up: bool) -> std::io::Result<Vec<Interface>> {
    let mut ifaddrs_ptr: *mut libc::ifaddrs = std::ptr::null_mut();
    let ret = unsafe { libc::getifaddrs(&mut ifaddrs_ptr) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let _guard = IfaddrsGuard(ifaddrs_ptr);

    let mut interfaces: Vec<Interface> = Vec::new();

    fn get_if_mut<'a>(
        interfaces: &'a mut Vec<Interface>,
        if_name: &str,
        ifa_name: *const libc::c_char,
        if_flags: u32,
    ) -> &'a mut Interface {
        let pos = match interfaces.iter().rev().position(|x| x.name == if_name) {
            Some(n) => interfaces.len() - n - 1,
            _ => {
                let mut flags = IfFlags::empty();
                if (if_flags & (libc::IFF_UP as u32)) != 0 {
                    flags.insert(IfFlags::UP);
                }
                if (if_flags & (libc::IFF_BROADCAST as u32)) != 0 {
                    flags.insert(IfFlags::BROADCAST);
                }
                if (if_flags & (libc::IFF_MULTICAST as u32)) != 0 {
                    flags.insert(IfFlags::MULTICAST);
                }
                if (if_flags & (libc::IFF_LOOPBACK as u32)) != 0 {
                    flags.insert(IfFlags::LOOPBACK);
                }
                if (if_flags & (libc::IFF_POINTOPOINT as u32)) != 0 {
                    flags.insert(IfFlags::PPP);
                }
                // TAP or TUN
                #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
                if (if_flags & (libc::IFF_TUN as u32)) != 0 {
                    flags.insert(IfFlags::TUN);
                }
                #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
                if (if_flags & (libc::IFF_TAP as u32)) != 0 {
                    flags.insert(IfFlags::TAP);
                }
                let popp_noarp = (libc::IFF_POINTOPOINT | libc::IFF_NOARP) as u32;
                if (if_flags & popp_noarp) == popp_noarp {
                    if flags.contains(IfFlags::TAP) {
                        flags.remove(IfFlags::TAP);
                    } else {
                        flags.insert(IfFlags::TUN);
                    }
                }

                let index = unsafe { libc::if_nametoindex(ifa_name) } as usize;

                interfaces.push(Interface {
                    name: if_name.to_string(),
                    friendly_name: None,
                    index,
                    ipv6_index: index,
                    flags,
                    ips: Vec::new(),
                    mac_addr: None,
                });
                interfaces.len() - 1
            }
        };
        &mut interfaces[pos]
    }

    let mut curr = ifaddrs_ptr;
    while !curr.is_null() {
        let ifa = unsafe { &*curr };
        curr = ifa.ifa_next;

        if ifa.ifa_name.is_null() {
            continue;
        }

        let if_flags = ifa.ifa_flags as u32;
        if only_up && (if_flags & (libc::IFF_UP as u32)) == 0 {
            continue;
        }

        let if_name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        let nif = get_if_mut(&mut interfaces, &if_name, ifa.ifa_name, if_flags);

        if ifa.ifa_addr.is_null() {
            continue;
        }

        let family = unsafe { (*ifa.ifa_addr).sa_family as libc::c_int };

        if family == libc::AF_INET {
            nif.flags.insert(IfFlags::IPV4);
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let netmask = unsafe { extract_ipv4_netmask(ifa.ifa_netmask) };
            if let Ok(net) = IpNetwork::with_netmask(IpAddr::V4(ip), IpAddr::V4(netmask)) {
                nif.ips.push(net);
            }
        } else if family == libc::AF_INET6 {
            nif.flags.insert(IfFlags::IPV6);
            let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let netmask = unsafe { extract_ipv6_netmask(ifa.ifa_netmask) };
            if let Ok(net) = IpNetwork::with_netmask(IpAddr::V6(ip), IpAddr::V6(netmask)) {
                nif.ips.push(net);
            }
        } else if let Some(mac) = unsafe { extract_mac_addr(ifa.ifa_addr) } {
            if nif.mac_addr.is_none() {
                nif.mac_addr = Some(mac);
            }
        }
    }

    for nif in &mut interfaces {
        if nif.mac_addr.is_none() {
            nif.flags.remove(IfFlags::TAP);
        } else {
            nif.flags.remove(IfFlags::TUN);
        }
    }

    Ok(interfaces)
}

/// Get all network interfaces' IP addresses.
///
/// `only_up` controls whether only up interfaces' IP addresses are returned.
pub fn get_ifaddrs(only_up: bool) -> std::io::Result<Vec<IpNetwork>> {
    let mut addrs = vec![];
    for nif in get_interfaces(only_up)? {
        addrs.extend(nif.ips);
    }
    Ok(addrs)
}
