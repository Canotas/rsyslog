---
rfc: 2460
title: Internet Protocol, Version 6 (IPv6)
module: contrib/impcap/ipv6_parser.c, runtime/net.c
status: PARTIAL
date: 2026-03-20
---
# RFC 2460 — Internet Protocol, Version 6

## Scope Assessment
`contrib/impcap/ipv6_parser.c` parses raw IPv6 headers for passive capture. rsyslog sets `IPV6_V6ONLY` on IPv6 listening sockets.

## Clause-by-Clause Analysis

### §3 IPv6 Header Format (impcap parsing)
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Version = 6 | Must be validated | ⚠️ | ipv6_parser.c:69–76 | `IPV6_VERSION` macro defined but not validated |
| Traffic Class | Extracted | ✅ | ipv6_parser.c:73 | `IPV6_TC()` macro |
| Flow Label | Extracted | ✅ | ipv6_parser.c:76 | `IPV6_FLOW()` macro |
| Payload Length | Not cross-validated | ⚠️ | ipv6_parser.c:236 | Minimum 40 bytes checked, payload length field not validated |
| Next Header | Drives extension header chain | ✅ | ipv6_parser.c:252 | `nextHeader` drives dispatch |
| Hop Limit | Extracted as `net_ttl` | ✅ | ipv6_parser.c:250 | |
| Source/Dest Addresses | Extracted via `inet_ntop()` | ✅ | ipv6_parser.c:245–246 | |

### §4 Extension Headers
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Hop-by-Hop Options | Parsed and skipped | ✅ | ipv6_parser.c:108–128 | Length computed per RFC 2460 formula |
| Routing Header | Partially parsed | ⚠️ | ipv6_parser.c:152–191 | Only Type 0 routing extracted; other types skipped silently |
| Fragment Header | Parsed | ✅ | ipv6_parser.c:195–217 | Offset, M-flag, ID extracted |
| Destination Options | Parsed and skipped | ✅ | ipv6_parser.c:130–150 | |

### §7 IPV6_V6ONLY
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| IPV6_V6ONLY | Set on IPv6 server sockets | ✅ | net.c:1292, nsd_ptcp.c:599, imptcp.c:607 | Prevents dual-stack ambiguity |

## Non-Conformances

### NC-001: IPv6 version field not validated (impcap)
- **Clause:** §3
- **Requirement:** Version field must be 6
- **Severity:** LOW (passive capture parser only)
- **Fix:** Add version check in `ipv6_parse()` before processing

### NC-002: Type 0 Routing Header processed (deprecated)
- **Clause:** §4 (see also RFC 5095 deprecation)
- **Requirement:** Type 0 RH is deprecated — processing should be noted
- **Severity:** LOW (informational; passive capture)

## Verdict: PARTIAL
