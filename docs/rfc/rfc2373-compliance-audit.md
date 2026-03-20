---
rfc: 2373
title: IP Version 6 Addressing Architecture
module: contrib/impcap/ipv6_parser.c, runtime/net.c, runtime/nsd_gtls.c
status: COMPLIANT
date: 2026-03-20
---
# RFC 2373 — IP Version 6 Addressing Architecture

## Scope Assessment
rsyslog delegates all IPv6 address parsing/formatting to OS-provided functions (`inet_pton()`, `inet_ntop()`). `contrib/impcap/ipv6_parser.c` parses captured raw IPv6 packets using `inet_ntop(AF_INET6)`. `runtime/net.c` uses `inet_ntop(AF_INET6)` for address display.

## Clause-by-Clause Analysis

### §2.2 Text Representation of Addresses
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| 8 groups of 16-bit hex | Text representation | ✅ | ipv6_parser.c:245–246, net.c:1636 | OS `inet_ntop()` correctly implements RFC 2373 §2.2 |
| `::` notation for zeros | Handled by `inet_ntop()` | ✅ | OS function | Delegated to OS |
| Parsing: `inet_pton()` | Accept RFC 2373 format | ✅ | nsd_gtls.c:2181 | OS function |

### §2.5.4 IPv4-Mapped IPv6 Addresses
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Handle `::ffff:a.b.c.d` | Correctly detected | ✅ | net.c:721 | `AF_INET6` case checks for v6-mapped v4 |

## Non-Conformances
None identified.

## Verdict: COMPLIANT
