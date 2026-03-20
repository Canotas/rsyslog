---
rfc: 791
title: Internet Protocol
module: plugins/omudpspoof/omudpspoof.c, runtime/net.c, contrib/impcap/
status: COMPLIANT
date: 2026-03-20
---
# RFC 791 — Internet Protocol

## Scope Assessment
rsyslog is not an IP router. However `omudpspoof` constructs raw IPv4 packets using libnet, and `runtime/net.c` sets `IP_FREEBIND`. `contrib/impcap/ipv6_parser.c` parses captured raw IP headers (passive, read-only).

## Direct Implementation Responsibilities
- `omudpspoof.c`: constructs raw IPv4 headers (TOS, TTL, ID, fragmentation offset) via `libnet_build_ipv4()`
- `runtime/net.c`: sets `IP_FREEBIND` on IPv4 sockets
- `impcap`: passive parsing of captured IP traffic

## Clause-by-Clause Analysis

### §3.1 Internet Header Format (omudpspoof)
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Version | Must be 4 | ✅ | omudpspoof.c:438 | Set implicitly by libnet |
| TOS | May be set | ✅ | omudpspoof.c:440, 499 | Hardcoded 0 (routine/best-effort) |
| TTL | Must be set | ✅ | omudpspoof.c:443, 502 | Hardcoded 64 — standard default |
| ID | Must be unique per src/dst pair | ✅ | omudpspoof.c:441 | `ip_id` variable used |
| Flags/Fragment Offset | Must be correct for fragmentation | ✅ | omudpspoof.c:442, 488, 492 | `IP_MF` and offset computed per-fragment correctly |
| Checksum | Must be computed | ✅ | omudpspoof.c:445 | `0` passed → libnet computes checksum |
| Protocol | Must be IPPROTO_UDP | ✅ | omudpspoof.c:444 | `IPPROTO_UDP` |

## Non-Conformances
None identified.

## Verdict: COMPLIANT
