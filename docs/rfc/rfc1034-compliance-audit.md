---
rfc: 1034
title: Domain Names — Concepts and Facilities
module: runtime/dnscache.c, runtime/net.c
status: COMPLIANT
date: 2026-03-20
---
# RFC 1034 — Domain Names — Concepts and Facilities

## Scope Assessment
rsyslog performs PTR lookups and forward DNS lookups via OS resolver (`getnameinfo()`, `getaddrinfo()`). Implements a hash-table DNS cache with optional TTL. Implements malicious PTR detection (cross-check PTR result with forward lookup).

## Direct Implementation Responsibilities
- Reverse PTR resolution: `dnscache.c:resolveAddr()` calls `getnameinfo()` with `NI_NAMEREQD`
- Forward validation of PTR results via `getaddrinfo()` with `AI_NUMERICHOST`
- DNS caching: `dnscache.c` hash-table cache
- Configurable: DNS can be disabled via `net.enabledns`/`$DisableDNS`

## Clause-by-Clause Analysis

### §2 — Conceptual Framework
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Name resolution | Use resolver for name→address | ✅ | net.c:1191, nsd_ptcp.c:562 | `getaddrinfo()` used consistently |
| PTR lookups | Reverse address→name mapping | ✅ | dnscache.c:261–274 | `getnameinfo()` with `NI_NAMEREQD` |
| Malicious PTR detection | Cross-check PTR via forward lookup | ✅ | dnscache.c:277–316 | `getaddrinfo(AI_NUMERICHOST)` double-check |
| DNS disabling | Optional suppression | ✅ | dnscache.c:268 | `glbl.GetDisableDNS()` honored |
| Case insensitivity | DNS names are case-insensitive | ✅ | dnscache.c:319–321 | `tolower()` applied before storage |

## Non-Conformances
None identified.

## Verdict: COMPLIANT
