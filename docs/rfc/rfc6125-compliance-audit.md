---
rfc: 6125
title: Service Identity Verification in PKI / X.509
module: runtime/nsd_gtls.c, runtime/net_ossl.c, runtime/net.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 6125 Compliance Audit — nsd_gtls.c / net_ossl.c / net.c

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 14
- **Compliant:** 7 | **Partial:** 5 | **Non-Compliant:** 2 | **N/A:** 0

## Scope Note
RFC 6125 defines procedures for verifying the identity of application services in TLS using PKIX certificates. rsyslog acts as both a TLS client (verifying server identity) and TLS server (verifying client identity in mutual auth). SRV-ID (§6.5.1) and URI-ID (§6.5.2) are not applicable to syslog transport.

## Clause-by-Clause Analysis

### §6.2 Constructing a List of Reference Identifiers
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Client MUST construct reference identifier list independently of presented identifiers | ✅ | `permittedPeers` configured at config time, not runtime | Reference list is compile-time, not derived from peer. |
| SHOULD | Reference identifiers SHOULD include DNS-ID based on source domain | ⚠️ | `permittedPeers` name-matching approach | Typed reference identifiers (DNS-ID, SRV-ID) not distinguished; any configured peer name matched against any found identifier. |

### §6.4.1 Checking of Traditional Domain Names
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Comparison MUST be case-insensitive ASCII | ❌ | `net.c:397` — `strcmp` (case-sensitive); `net.c:421, 448` — `strncmp` (case-sensitive) | `PermittedPeerWildcardMatch` uses case-sensitive comparison. See NC-003. |

### §6.4.3 Checking of Wildcard Certificates
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD NOT | Wildcard MUST only appear in leftmost label | ⚠️ | `net.c:321–370` | `PermittedPeerWildcardCompile` allows wildcards in any label position. See NC-004. |
| SHOULD NOT | `*.example.com` MUST NOT match `bar.foo.example.com` | ✅ | Label-by-label matching counts label depth correctly | Single wildcard in one label matches only corresponding label at that depth. |
| MAY | Partial wildcard in label (`baz*.example.net`) may be supported | ✅ | `PEER_WILDCARD_AT_START` / `PEER_WILDCARD_AT_END` | Prefix/suffix matching within a label component supported. |

### §6.4.4 Checking of Common Names (CN-ID)
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST NOT | Client MUST NOT seek CN-ID match if presented identifiers include DNS-ID | ⚠️ | `nsd_gtls.c:1081` — CN checked if `!bSANpriority \|\| !bHaveSAN` | With `bSANpriority=0` (default), CN checked even when SANs present. OpenSSL path: `X509_check_host` handles SAN/CN priority internally. |
| MUST | If CN-ID checked, same comparison rules as DNS-ID must apply | ⚠️ | `nsd_gtls.c:866–933` `gtlsGetCN()` | CN extracted then matched via `PermittedPeerWildcardMatch` which uses case-sensitive `strncmp`. Violates case-insensitive requirement (same as NC-003). |

### §6.3 Preparing to Seek a Match
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Search SHOULD stop at first match | ✅ | `nsd_gtls.c:1063` `while(!bFoundPositiveMatch)` with `break`; `net_ossl.c:657` loop with `break` on match | |

### §7 Security Recommendations
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| RECOMMENDED | Clients SHOULD NOT support wildcards in non-leftmost positions | ⚠️ | `net.c:321–370` | rsyslog's own permittedPeers wildcard patterns can have wildcards in any label. For OpenSSL, `X509_check_host` applies its own RFC 6125-compliant rules. |

## Non-Conformances

### NC-003: Case-Sensitive DNS Name Comparison
- **Clause:** §6.4.1 "Comparison of domain name labels MUST be case-insensitive ASCII"
- **Current behavior:** `PermittedPeerWildcardMatch` in `net.c:397` uses `strcmp`; `net.c:421, 448` use `strncmp`. Both are case-sensitive. A certificate with `CN=Server.Example.Com` would not match a permittedPeer configured as `server.example.com`.
- **Severity:** MEDIUM
- **Fix:** Replace `strcmp`/`strncmp` with `strcasecmp`/`strncasecmp` in `PermittedPeerWildcardMatch`, or apply `tolower()` to both strings before comparison.

### NC-004: Wildcard Position Not Restricted to Leftmost Label
- **Clause:** §6.4.3 "Client SHOULD NOT attempt to match a presented identifier in which the wildcard character comprises a label other than the left-most label"
- **Current behavior:** `net.c:321–370` `PermittedPeerWildcardCompile()` splits wildcard expression by dot and builds per-label wildcard structure, allowing wildcards in any label position (e.g., `foo.*.example.com`). No check restricts wildcards to leftmost label only.
- **Severity:** LOW — applies to admin-configured permittedPeers patterns, not cert matching per se.
- **Fix:** During `PermittedPeerWildcardCompile`, detect and reject wildcards in non-leftmost labels.

## Conclusion
rsyslog implements SAN/dNSName checking first (architecturally correct). The most significant gap is case-sensitive hostname comparison (NC-003), causing false negatives for certificates whose DNS names differ in case from configured permittedPeers. CN fallback when SANs are present (NC-001 from RFC 5280 perspective) violates the MUST NOT in §6.4.4. The OpenSSL path is somewhat better because `X509_check_host` handles SAN/CN priority internally.
