# ifaddrsx

[![Crates.io](https://img.shields.io/crates/v/ifaddrsx.svg)](https://crates.io/crates/ifaddrsx)
[![Documentation](https://docs.rs/ifaddrsx/badge.svg)](https://docs.rs/ifaddrsx)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

A lightweight, fast, and cross-platform Rust library to retrieve network interfaces, IP addresses (with accurate subnet masks), interface flags, and MAC addresses.

Works natively on **Windows**, **Linux**, **macOS**, **iOS**, **Android**, and **\*BSD** without heavy external dependencies.

---

## Highlights

- **Cross-Platform**: First-class support for Windows, Linux, macOS, iOS, Android (API 24+), FreeBSD, OpenBSD, and NetBSD.
- **Accurate Subnet Masks**: Robust netmask parser that handles BSD/macOS kernel quirks (truncated `sa_len` and uninitialized `sa_family`), avoiding silent `/32` or `/128` fallbacks.
- **Hardware MAC Address**: Automatically extracts physical MAC addresses via `AF_PACKET` on Linux/Android and `AF_LINK` on macOS/iOS/BSD.
- **Interface Classification**: Rich flags for `UP`, `BROADCAST`, `MULTICAST`, `LOOPBACK`, `PPP`, `TUN`, `TAP`, `IPV4`, and `IPV6`.
- **IPv6 Utility Suite**: Built-in helpers for EUI-64 SLAAC detection, MAC address reconstruction, Scope classification (Link-Local, ULA, Global Unicast), and transition mechanisms (6to4, Teredo).
- **Lightweight**: Minimal dependencies — relies directly on standard OS APIs (`libc` on Unix-like systems, `iphlpapi` on Windows).

---

## Platform Support

| Platform | Underlying Mechanism | MAC Address | Netmask Accuracy |
| --- | --- | --- | --- |
| **Windows** (7+, Server 2008+) | `GetAdaptersAddresses` (`iphlpapi`) | Yes | Full (via prefix length) |
| **Linux** (glibc & musl) | `getifaddrs` + `AF_PACKET` (`sockaddr_ll`) | Yes | Full |
| **macOS** & **iOS** | `getifaddrs` + `AF_LINK` (`sockaddr_dl`) | Yes | Full (handles XNU truncation) |
| **Android** (API 24+) | Bionic `getifaddrs` + `AF_PACKET` | Yes | Full |
| **FreeBSD / OpenBSD / NetBSD** | `getifaddrs` + `AF_LINK` (`sockaddr_dl`) | Yes | Full |

---

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
ifaddrsx = "0.3"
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

### 2. Filter Global Public vs. Link-Local IPv6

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

### 3. Reconstruct MAC Address from IPv6 SLAAC Address

According to RFC 4291, standard SLAAC generates an Interface Identifier from the MAC address. You can verify and extract the original MAC:

```rust
use ifaddrsx::{is_eui64_slaac, mac_from_eui64_slaac, eui64_slaac_from_mac};
use std::net::Ipv6Addr;

fn main() {
    let ip: Ipv6Addr = "fe80::21a:2bff:fe3c:4d5e".parse().unwrap();

    if is_eui64_slaac(&ip) {
        let mac = mac_from_eui64_slaac(&ip).unwrap();
        println!(
            "Reconstructed MAC: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        ); // Outputs: 00:1a:2b:3c:4d:5e
    }

    // You can also synthesize a SLAAC IPv6 from a /64 prefix and a MAC:
    let mac = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
    let prefix: Ipv6Addr = "2001:db8:1234:5678::".parse().unwrap();
    let slaac_ip = eui64_slaac_from_mac(&prefix, &mac);
    assert_eq!(slaac_ip, "2001:db8:1234:5678:21a:2bff:fe3c:4d5e".parse::<Ipv6Addr>().unwrap());
}
```

### 4. Flat List of All IP Networks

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
| `get_ifaddrs` | `(only_up: bool) -> io::Result<Vec<IpNetwork>>` | Retrieve a flat list of all assigned IP networks. |

### `Interface` Struct & Methods

```rust
pub struct Interface {
    pub name: String,
    pub index: usize,
    pub ipv6_index: usize,
    pub flags: IfFlags,
    pub ips: Vec<IpNetwork>,
    pub mac_addr: Option<[u8; 6]>,
    // ...
}
```

- `friendly_name(&self) -> &str`: Returns the user-friendly adapter name on Windows, or `name` on other platforms.
- `is_up(&self) -> bool`: Checks if the interface is running (`IfFlags::UP`).
- `is_loopback(&self) -> bool`: Checks if this is a loopback interface (`IfFlags::LOOPBACK`).
- `ipv4_addrs(&self) -> impl Iterator<Item = Ipv4Addr>`: Iterator over assigned IPv4 addresses.
- `ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over assigned IPv6 addresses.
- `global_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over publicly routable IPv6 addresses (`2000::/3`).
- `link_local_ipv6_addrs(&self) -> impl Iterator<Item = Ipv6Addr>`: Iterator over Link-Local IPv6 addresses (`fe80::/10`).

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

### IPv6 Utility Functions

| Function | Description |
| --- | --- |
| `is_eui64_slaac(&Ipv6Addr) -> bool` | Returns `true` if Interface ID contains `0xFF, 0xFE` (RFC 4291). |
| `mac_from_eui64_slaac(&Ipv6Addr) -> Option<[u8; 6]>` | Reconstructs the 48-bit MAC address from an EUI-64 SLAAC address. |
| `eui64_slaac_from_mac(&Ipv6Addr, &[u8; 6]) -> Ipv6Addr` | Synthesizes an EUI-64 SLAAC address from a `/64` prefix and MAC. |
| `is_link_local_ipv6(&Ipv6Addr) -> bool` | Checks if the address is Link-Local (`fe80::/10`, RFC 4291). |
| `is_unique_local_ipv6(&Ipv6Addr) -> bool` | Checks if the address is a Unique Local Address (ULA, `fc00::/7`, RFC 4193). |
| `is_global_unicast_ipv6(&Ipv6Addr) -> bool` | Checks if the address is a Global Unicast Address (`2000::/3`, RFC 3587). |
| `is_documentation_ipv6(&Ipv6Addr) -> bool` | Checks if the address is reserved for documentation (`2001:db8::/32`, RFC 3849). |
| `to_6to4_ipv4(&Ipv6Addr) -> Option<Ipv4Addr>` | Extracts the embedded public IPv4 address from a 6to4 address (`2002::/16`). |
| `teredo_client_info(&Ipv6Addr) -> Option<(Ipv4Addr, u16)>` | Extracts the client mapped IPv4 and UDP port from a Teredo address (`2001:0::/32`). |

---

## License

This project is licensed under the [MIT License](LICENSE).

## Contributing

Pull requests and issues are welcome on [GitHub](https://github.com/spritetong/ifaddrsx)!
