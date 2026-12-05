// Copyright 2022-2026 Sprite Tong (<spritetong@gmail.com>)
//
// Licensed under the MIT License.
// <https://github.com/spritetong/ifaddrsx>
// SPDX-License-Identifier: MIT

use ipnetwork::IpNetwork;
use libc::{c_char, wchar_t};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use winapi::shared::ifdef::IfOperStatusUp;
use winapi::shared::ipifcons::*;
use winapi::shared::nldef::{
    IpDadStateDeprecated, IpDadStateDuplicate, IpDadStatePreferred, IpDadStateTentative,
    IpSuffixOriginDhcp, IpSuffixOriginManual, IpSuffixOriginRandom,
};
use winapi::shared::ntdef::ULONG;
use winapi::shared::winerror::*;
use winapi::shared::ws2def::{AF_INET, AF_INET6, SOCKADDR_IN};
use winapi::shared::ws2ipdef::SOCKADDR_IN6_LH;
use winapi::um::iphlpapi::*;
use winapi::um::iptypes::*;

use crate::{AddrFlags, DadState, IfAddr, IfFlags, Interface};

fn cstr_to_string(cstr: *const c_char) -> String {
    unsafe { CStr::from_ptr(cstr).to_string_lossy().into() }
}

fn wcs_to_string(wstr: *const wchar_t) -> String {
    unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(wstr, libc::wcslen(wstr))) }
}

fn get_adapter_addresses() -> std::io::Result<Vec<u8>> {
    let mut size: ULONG = 1000;
    let mut buffer = Vec::<u8>::with_capacity(size as usize);

    for _ in 0..10 {
        match unsafe {
            GetAdaptersAddresses(
                0,
                0,
                std::ptr::null_mut(),
                buffer.as_ptr() as PIP_ADAPTER_ADDRESSES,
                &mut size,
            )
        } {
            ERROR_SUCCESS => return Ok(buffer),
            ERROR_BUFFER_OVERFLOW if size > 0 => {
                // Enlarge the buffer and try again.
                buffer.reserve(size as usize);
            }
            _ => break,
        }
    }

    Err(std::io::Error::other("GetAdaptersAddresses failed"))
}

/// Get all network interfaces.
///
/// `only_up` controls whether only up interfaces are returned.
#[allow(non_upper_case_globals)]
pub fn get_interfaces(only_up: bool) -> std::io::Result<Vec<Interface>> {
    unsafe {
        let buffer = get_adapter_addresses()?;

        let mut res = Vec::new();
        let mut adapter = buffer.as_ptr() as PIP_ADAPTER_ADDRESSES;
        while !adapter.is_null() {
            let a = &*adapter;

            if !only_up || a.OperStatus == IfOperStatusUp {
                let mut nif = Interface {
                    name: cstr_to_string(a.AdapterName),
                    friendly_name: Some(wcs_to_string(a.FriendlyName)),
                    index: a.u.s().IfIndex as usize,
                    ipv6_index: a.Ipv6IfIndex as usize,
                    flags: IfFlags::empty(),
                    ips: Vec::new(),
                    mac_addr: if a.PhysicalAddressLength >= 6
                        && !a.PhysicalAddress[..6].iter().all(|&x| x == 0)
                    {
                        a.PhysicalAddress[..6].try_into().ok()
                    } else {
                        None
                    },
                };

                if a.OperStatus == IfOperStatusUp {
                    nif.flags.insert(IfFlags::UP);
                }
                nif.flags.insert(IfFlags::BROADCAST);
                if a.NoMulticast() == 0 {
                    nif.flags.insert(IfFlags::MULTICAST);
                }
                if a.Ipv4Enabled() != 0 {
                    nif.flags.insert(IfFlags::IPV4);
                }
                if a.Ipv6Enabled() != 0 {
                    nif.flags.insert(IfFlags::IPV6);
                }
                match a.IfType {
                    IF_TYPE_PPP => nif.flags.insert(IfFlags::PPP),
                    IF_TYPE_SOFTWARE_LOOPBACK => nif.flags.insert(IfFlags::LOOPBACK),
                    IF_TYPE_PROP_VIRTUAL if a.PhysicalAddressLength == 0 => {
                        nif.flags.insert(IfFlags::TUN)
                    }
                    IF_TYPE_PROP_VIRTUAL => nif.flags.insert(IfFlags::TAP),
                    _ => (),
                }

                let mut current = a.FirstUnicastAddress;
                while !current.is_null() {
                    let addr = &*current;
                    let ip = match (*addr.Address.lpSockaddr).sa_family as i32 {
                        AF_INET => {
                            let sin = *(addr.Address.lpSockaddr as *const SOCKADDR_IN);
                            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                                *sin.sin_addr.S_un.S_addr(),
                            ))))
                        }
                        AF_INET6 => {
                            let sin6 = *(addr.Address.lpSockaddr as *const SOCKADDR_IN6_LH);
                            Some(IpAddr::V6(Ipv6Addr::from(*sin6.sin6_addr.u.Byte())))
                        }
                        _ => None,
                    };

                    if let Some(ip) = ip {
                        if let Ok(net) = IpNetwork::new(ip, addr.OnLinkPrefixLength) {
                            let mut flags = AddrFlags::empty();
                            let dad_state = match addr.DadState {
                                IpDadStatePreferred => {
                                    flags.insert(AddrFlags::PREFERRED);
                                    DadState::Preferred
                                }
                                IpDadStateDeprecated => {
                                    flags.insert(AddrFlags::DEPRECATED);
                                    DadState::Deprecated
                                }
                                IpDadStateTentative => {
                                    flags.insert(AddrFlags::TENTATIVE);
                                    DadState::Tentative
                                }
                                IpDadStateDuplicate => {
                                    flags.insert(AddrFlags::DUPLICATE);
                                    DadState::Duplicate
                                }
                                _ => DadState::Unknown,
                            };

                            // If PreferredLifetime is 0 and ValidLifetime > 0, the address is deprecated
                            if addr.PreferredLifetime == 0 && addr.ValidLifetime > 0 {
                                flags.remove(AddrFlags::PREFERRED);
                                flags.insert(AddrFlags::DEPRECATED);
                            }

                            match addr.SuffixOrigin {
                                IpSuffixOriginRandom => flags.insert(AddrFlags::TEMPORARY),
                                IpSuffixOriginManual => flags.insert(AddrFlags::PERMANENT),
                                IpSuffixOriginDhcp => flags.insert(AddrFlags::DYNAMIC),
                                _ => (),
                            }

                            nif.ips.push(IfAddr {
                                addr: net,
                                flags,
                                dad_state,
                                preferred_lifetime: Some(addr.PreferredLifetime),
                                valid_lifetime: Some(addr.ValidLifetime),
                            });
                        }
                    }

                    current = addr.Next;
                }

                nif.sort_ips();
                res.push(nif);
            }

            adapter = a.Next;
        }

        Ok(res)
    }
}

/// Get all network interfaces' IP addresses.
///
/// `only_up` controls whether only up interfaces' IP addresses are returned.
pub fn get_ifaddrs(only_up: bool) -> std::io::Result<Vec<IfAddr>> {
    let mut addrs = Vec::new();
    for nif in get_interfaces(only_up)? {
        addrs.extend(nif.ips);
    }
    Ok(addrs)
}
