# ifaddrsx

[![Crates.io](https://img.shields.io/crates/v/ifaddrsx.svg)](https://crates.io/crates/ifaddrsx)
[![Documentation](https://docs.rs/ifaddrsx/badge.svg)](https://docs.rs/ifaddrsx)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

A lightweight, fast, and cross-platform Rust library to retrieve network interfaces, IP addresses (with accurate subnet masks), address lifecycle flags (Preferred / Deprecated / Temporary), interface flags, and MAC addresses.

Works natively on **Windows**, **Linux**, **macOS**, **iOS**, **Android**, and **\*BSD** without heavy external dependencies.

---

## Highlights

- **Cross-Platform**: First-class support for Windows, Linux, macOS, iOS, Android (API 24+), FreeBSD, OpenBSD, and NetBSD.
- **IP Lifecycle & Flags**: Complete detection of IPv6 `Deprecated` addresses (preventing stale address selection during SLAAC prefix rotation), RFC 4941 temporary/privacy addresses, DAD states (Tentative, Duplicate), and remaining lifetimes.
- **Accurate Subnet Masks**: Robust netmask parser that handles BSD/macOS kernel quirks (truncated `sa_len` and uninitialized `sa_family`), avoiding silent `/32` or `/128` fallbacks.
- **Hardware MAC Address**: Automatically extracts physical MAC addresses via `AF_PACKET` on Linux/Android and `AF_LINK` on macOS/iOS/BSD.
- **Interface Classification**: Rich flags for `UP`, `BROADCAST`, `MULTICAST`, `LOOPBACK`, `PPP`, `TUN`, `TAP`, `IPV4`, and `IPV6`.
- **IPv6 Utility Suite**: Built-in helpers for EUI-64 SLAAC detection, MAC address reconstruction, Scope classification (Link-Local, ULA, Global Unicast), and transition mechanisms (6to4, Teredo).
- **Lightweight**: Minimal dependencies — relies directly on standard OS APIs (`libc` on Unix-like systems, `iphlpapi` on Windows).

---

## Platform Support

| Platform | Underlying Mechanism | MAC Address | Netmask Accuracy | IP Flags & Deprecated State |
| --- | --- | --- | --- | --- |
| **Windows** (7+, Server 2008+) | `GetAdaptersAddresses` (`iphlpapi`) | Yes | Full (via prefix length) | Yes (`DadState`, lifetimes, `SuffixOrigin`) |
| **Linux** (glibc & musl) | `getifaddrs` + `AF_PACKET` (`sockaddr_ll`) | Yes | Full | Yes (`/proc/net/if_inet6` flags & DAD) |
| **macOS** & **iOS** | `getifaddrs` + `AF_LINK` (`sockaddr_dl`) | Yes | Full (handles XNU truncation) | Yes (`SIOCGIFAFLAG_IN6`) |
| **Android** (API 24+) | Bionic `getifaddrs` + `AF_PACKET` | Yes | Full | Yes (`/proc/net/if_inet6` with graceful fallback) |
| **FreeBSD / OpenBSD / NetBSD** | `getifaddrs` + `AF_LINK` (`sockaddr_dl`) | Yes | Full | Yes (`SIOCGIFAFLAG_IN6` on FreeBSD) |

---

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
ifaddrsx = "0.5"
```

Or via `cargo`:

```bash
cargo add ifaddrsx
```

---

## Quick Start

### 1. Enumerate All Network Interfaces

```rust
use ifaddrsx::get_interfaces;

fn main() -> std::io::Result<()> {
    // Pass `true` to only list UP/active interfaces, or `false` for all.
    let interfaces = get_interfaces(true)?;

    for iface in interfaces {
        println!("========================================");
        println!("Interface: {} ({})", iface.name, iface.friendly_name());
        println!("  Index:      {}", iface.index);
        println!("  Flags:      {:?}", iface.flags);
        println!("  Is Up:      {}", iface.is_up());
        println!("  Loopback:   {}", iface.is_loopback());

        if let Some(mac) = iface.mac_addr {
            println!(
                "  MAC:        {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            );
        }

        println!("  IPs (CIDR):");
        for ip in &iface.ips {
            println!("    - {}", ip);
        }
    }

    Ok(())
}
```

### 2. Prefix-Rotation Safe IPv6 Selection (Skip Deprecated Addresses)

When ISPs rotate IPv6 prefixes or SLAAC privacy addresses expire, old addresses become `Deprecated`. Use `preferred_global_ipv6_addrs()` to select only valid outgoing addresses:

```rust
use ifaddrsx::get_interfaces;

fn main() -> std::io::Result<()> {
    for iface in get_interfaces(true)? {
        // Automatically skips deprecated, tentative, and duplicate IPv6 addresses:
        for ip in iface.preferred_global_ipv6_addrs() {
            println!("Interface {} active GUA IPv6: {}", iface.name, ip);
        }

        // Or inspect individual address status:
        for addr in &iface.ips {
            println!(
                "  IP: {}, Preferred: {}, Deprecated: {}, Temporary: {}",
                addr.ip(),
                addr.is_preferred(),
                addr.is_deprecated(),
                addr.is_temporary()
            );
        }
    }
    Ok(())
}
```

### 3. Filter Global Public vs. Link-Local IPv6

```rust
use ifaddrsx::get_interfaces;

fn main() -> std::io::Result<()> {
    for iface in get_interfaces(true)? {
        // Collect global routable IPv6 addresses (2000::/3)
        let global_v6s: Vec<_> = iface.global_ipv6_addrs().collect();
        if !global_v6s.is_empty() {
            println!("Interface {} has public IPv6: {:?}", iface.name, global_v6s);
        }

        // Collect link-local IPv6 addresses (fe80::/10)
        let link_local_v6s: Vec<_> = iface.link_local_ipv6_addrs().collect();
        if !link_local_v6s.is_empty() {
            println!("Interface {} has link-local IPv6: {:?}", iface.name, link_local_v6s);
        }
    }
    Ok(())
}
```

### 4. Reconstruct MAC Address from IPv6 SLAAC Address

According to RFC 4291, standard SLAAC generates an Interface Identifier from the MAC address. You can verify and extract the original MAC:

```rust
use ifaddrsx::Ipv6AddrExt;
use std::net::Ipv6Addr;

fn main() {
    let ip: Ipv6Addr = "fe80::21a:2bff:fe3c:4d5e".parse().unwrap();

    // Use extension trait methods directly on Ipv6Addr:
    if ip.is_eui64_slaac() {
        let mac = ip.mac_from_eui64_slaac().unwrap();
        println!(
            "Reconstructed MAC: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        ); // Outputs: 00:1a:2b:3c:4d:5e
    }

    // You can also synthesize a SLAAC IPv6 from a /64 prefix and a MAC:
    let mac = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
    let prefix: Ipv6Addr = "2001:db8:1234:5678::".parse().unwrap();
    let slaac_ip = Ipv6Addr::from_mac_slaac(&prefix, &mac);
    assert_eq!(slaac_ip, "2001:db8:1234:5678:21a:2bff:fe3c:4d5e".parse::<Ipv6Addr>().unwrap());
}
```

### 5. Flat List of All IP Addresses

If you only need the IP addresses:

```rust
use ifaddrsx::get_ifaddrs;

fn main() -> std::io::Result<()> {
    // `only_up = true`
    let ips = get_ifaddrs(true)?;
    for ip in ips {
        println!("{}", ip); // e.g. 192.168.1.50/24 or 2400:3200::1/64
    }
    Ok(())
}
```

---

## API Reference

### Top-Level Functions

| Function | Signature | Description |
| --- | --- | --- |
| `get_interfaces` | `(only_up: bool) -> io::Result<Vec<Interface>>` | Retrieve all network interfaces with full metadata. |
| `get_ifaddrs` | `(only_up: bool) -> io::Result<Vec<IfAddr>>` | Retrieve a flat list of all assigned IP addresses. |

### `Interface` Struct & Methods

```rust,ignore
pub struct Interface {
    pub name: String,
    pub index: usize,
    pub ipv6_index: usize,
    pub flags: IfFlags,
    pub ips: Vec<IfAddr>,
    pub mac_addr: Option<[u8; 6]>,
    // ...
}
```

- `friendly_name(&self) -> &str`: Returns the user-friendly adapter name on Windows, or `name` on other platforms.
- `is_up(&self) -> bool`: Checks if the interface is running (`IfFlags::UP`).
- `is_loopback(&self) -> bool`: Checks if this is a loopback interface (`IfFlags::LOOPBACK`).
- `ipv4_addrs(&self) -> impl Iterator<Item = Ipv4Addr>`: Iterator over assigned IPv4 addresses.
- `ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over assigned IPv6 addresses.
- `preferred_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over preferred IPv6 addresses (excluding deprecated, tentative, and duplicate).
- `global_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over publicly routable IPv6 addresses (`2000::/3`).
- `preferred_global_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over preferred global IPv6 addresses (filtering out deprecated addresses).
- `link_local_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over Link-Local IPv6 addresses (`fe80::/10`).
- `temporary_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over likely temporary IPv6 addresses (RFC 4941 / RFC 8981).
- `active_temporary_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over active preferred temporary IPv6 addresses.
- `cgnat_ipv4_addrs(&self) -> impl Iterator<Item = Ipv4Addr>`: Iterator over Carrier-Grade NAT IPv4 addresses (`100.64.0.0/10`, RFC 6598).

### `IfAddr` Struct & Address Flags

```rust,ignore
pub struct IfAddr {
    pub addr: IpNetwork,
    pub flags: AddrFlags,
    pub dad_state: DadState,
    pub preferred_lifetime: Option<u32>,
    pub valid_lifetime: Option<u32>,
}
```

- Implements `Deref<Target = IpNetwork>` and `DerefMut<Target = IpNetwork>`, so `addr.ip()`, `addr.prefix()`, etc., can be called directly.
- `is_preferred(&self) -> bool`: Returns `true` if the address is preferred for outgoing traffic.
- `is_deprecated(&self) -> bool`: Returns `true` if the address is deprecated (valid lifetime > 0, preferred lifetime == 0).
- `is_temporary(&self) -> bool`: Returns `true` if the address is an RFC 4941 privacy temporary address.

### `IfFlags` Bitflags

| Flag | Meaning |
| --- | --- |
| `IfFlags::UP` | Interface is active and running. |
| `IfFlags::BROADCAST` | Interface supports broadcast. |
| `IfFlags::MULTICAST` | Interface supports multicast. |
| `IfFlags::IPV4` | IPv4 address is configured. |
| `IfFlags::IPV6` | IPv6 address is configured. |
| `IfFlags::LOOPBACK` | Software loopback interface. |
| `IfFlags::PPP` | Point-to-point link. |
| `IfFlags::TUN` | TUN device (L3 tunnel, no Ethernet header). |
| `IfFlags::TAP` | TAP device (L2 Ethernet tunnel). |

### IP Extension Traits

All IP classification and transition utilities are provided as extension methods on `Ipv4Addr` and `Ipv6Addr` via the `Ipv4AddrExt` and `Ipv6AddrExt` traits:

```rust
use ifaddrsx::{Ipv4AddrExt, Ipv6AddrExt};
```

| Method | Trait / Target | Description |
| --- | --- | --- |
| `is_cgnat(&self)` | `Ipv4AddrExt` | Checks if IPv4 address is in CGNAT Shared Address Space (`100.64.0.0/10`, RFC 6598). |
| `to_6to4_ipv6(&self)` | `Ipv4AddrExt` | Synthesizes a 6to4 transition address (`2002::/16`, RFC 3056) from this IPv4 address. |
| `is_eui64_slaac(&self)` | `Ipv6AddrExt` | Returns `true` if Interface ID contains `0xFF, 0xFE` (RFC 4291). |
| `mac_from_eui64_slaac(&self)` | `Ipv6AddrExt` | Reconstructs the 48-bit MAC address from an EUI-64 SLAAC address. |
| `from_mac_slaac(prefix, mac)` | `Ipv6AddrExt` | Synthesizes an EUI-64 SLAAC address from a `/64` prefix and MAC. |
| `is_rfc4941_temporary(&self)` | `Ipv6AddrExt` | Returns whether the address is likely a temporary address (RFC 4941 / RFC 8981). |
| `is_link_local_ipv6(&self)` | `Ipv6AddrExt` | Checks if the address is Link-Local (`fe80::/10`, RFC 4291). |
| `is_unique_local_ipv6(&self)` | `Ipv6AddrExt` | Checks if the address is a Unique Local Address (ULA, `fc00::/7`, RFC 4193). |
| `is_global_unicast_ipv6(&self)` | `Ipv6AddrExt` | Checks if the address is a Global Unicast Address (`2000::/3`, RFC 3587). |
| `is_documentation_ipv6(&self)` | `Ipv6AddrExt` | Checks if the address is reserved for documentation (`2001:db8::/32`, RFC 3849). |
| `to_6to4_ipv4(&self)` | `Ipv6AddrExt` | Extracts the embedded public IPv4 address from a 6to4 address (`2002::/16`). |
| `teredo_client_info(&self)` | `Ipv6AddrExt` | Extracts client mapped IPv4 and UDP port from a Teredo address (`2001:0::/32`). |

---

## License

This project is licensed under the [MIT License](https://opensource.org/licenses/MIT).

## Contributing

Pull requests and issues are welcome on [GitHub](https://github.com/spritetong/ifaddrsx)!
