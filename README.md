# RenkuMdns

Shared pure-Rust (`#![forbid(unsafe_code)]`) RFC 6762 / RFC 6763 **mDNS & DNS-SD** library and single-owner daemon (`renku-mdnsd`) for **RenkuOS**.

## Why RenkuMdns?

Multiple RenkuOS services need mDNS/DNS-SD on UDP port `5353` (`224.0.0.251`):
- **[RenkuAirPrint](https://github.com/ltouati/RenkuAirPrint)** (`_ipp._tcp.local`, `_ipps._tcp.local`, `_universal._sub._ipp._tcp.local`)
- **[RenkuCast](https://github.com/ltouati/RenkuCast)** (`_airplay._tcp.local`, `_raop._tcp.local`, `_googlecast._tcp.local`)

`renku-mdnsd` owns UDP port `5353` in a single event loop and serves local clients over a `0600` Unix domain socket, preventing port conflicts and reliably capturing multicast-only printer/device replies.

## Features

- Full RFC 1035 / 6762 / 6763 wire codec (`PTR`, `SRV`, `TXT`, `A`, `AAAA`) with compression-loop protection and packet/RR DoS bounds.
- Multi-packet record correlation (`PTR` → `SRV` + `TXT` → `A`/`AAAA`) with automatic follow-up `SRV`/`TXT`/`A` queries for firmware that only answers initial `PTR` queries.
- AirPrint subtype support (`_universal._sub._ipp._tcp.local`, `_universal._sub._ipps._tcp.local`).
- TTL-aware service/host cache and RFC 6762 `ttl = 0` goodbye eviction and clean shutdown announcements.
- Strict LAN-only IPv4 filtering (RFC 1918 + RFC 3927 link-local).

## IPC Protocol

Framed Unix domain socket (`u32` big-endian length prefix, 64 KiB max frame, JSON payload) at `$RENKU_MDNSD_SOCKET` (default: `/tmp/renku-mdnsd.sock`):

| Request (`cmd`) | Description |
|---|---|
| `ping` | Health check (`pong`) |
| `browse` | Query `service_type` over mDNS with follow-up resolution and return `ResolvedService[]` |
| `resolve_host` | Resolve `<host>.local` to an IPv4 address |
| `register` | Announce a local service (`PTR`, subtypes, `SRV`, `TXT`, `A`) and answer LAN queries |
| `unregister` | Emit `ttl = 0` goodbye and remove registration |
| `list_services` | Return currently cached services (optionally filtered by `service_type`) |

## Build, Test & Package

```bash
# Run host unit & integration tests on Linux
cargo test --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings

# Cross-compile for RenkuOS (x86_64-unknown-haiku)
cargo build -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku

# Package standalone .hpkg
./scripts/build-hpkg.sh
```

## License

MIT License — see [LICENSE](LICENSE).
