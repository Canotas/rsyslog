---
rfc: 2253
title: LDAP — UTF-8 String Representation of Distinguished Names
module: runtime/nsd_gtls.c (gtlsGetCN function)
status: PARTIALLY COMPLIANT
date: 2026-03-20
---

# RFC 2253 Compliance Audit — nsd_gtls.c (gtlsGetCN)

## Summary
- **Status:** PARTIALLY COMPLIANT
- **Total clauses checked:** 8
- **Compliant:** 3 | **Partial:** 3 | **Non-Compliant:** 2 | **N/A:** 0

## Scope Note
RFC 2253 defines the UTF-8 string representation of X.500 Distinguished Names. GnuTLS's `gnutls_x509_crt_get_dn()` returns the DN as an RFC 2253-encoded string, and rsyslog custom-parses it in `gtlsGetCN` (`nsd_gtls.c:855–933`) to extract the Common Name. The OpenSSL driver uses `X509_NAME_oneline()` which produces a non-standard `/type=value/` format — OpenSSL path is not subject to RFC 2253 parsing requirements.

## Clause-by-Clause Analysis

### §2.1 Converting the RDNSequence
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | RDNs separated by comma | ✅ | `nsd_gtls.c:906` — `while(szDN[i] != '\0' && szDN[i] != ',')` | rsyslog uses comma as CN value terminator. GnuTLS produces standards-compliant comma-separated output. |

### §2.3 Converting AttributeTypeAndValue
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Attribute type followed by '=' then attribute value | ✅ | `nsd_gtls.c:892` — `if(szDN[i] == 'C' && szDN[i+1] == 'N' && szDN[i+2] == '=')` | Correctly looks for `CN=` prefix. |
| NOTE | Multi-valued RDNs contain '+' separator between AVAs | ⚠️ | `gtlsGetCN` | Does not handle '+' separator. If DN contains `CN=host+O=company`, CN extraction includes `host+O=company` as CN value. Low real-world risk for syslog certs. |

### §2.4 Converting an AttributeValue — Escaping
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Backslash-escaped special characters MUST be unescaped when parsing | ⚠️ | `nsd_gtls.c:907–912` | Only processes `\\`-prefixed characters by advancing index and appending next byte. Comment: "hex escapes are not implemented." |
| MUST | Hex escape sequences `\XX` MUST be decoded | ❌ | `nsd_gtls.c:908` | Explicit comment: "hex escapes are not implemented." Code treats byte after `\` as literal regardless of whether it is a hex digit pair. See NC-005. |
| MUST | `#` at start of attribute value indicates hex-encoded BER value | ❌ | Not handled | `gtlsGetCN` would return `#04024869` as a raw CN string without interpretation. Affects edge-case DN encoding. |

### §3 Parsing
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Semicolon may be used instead of comma as RDN separator | ❌ | `nsd_gtls.c:906` | Only comma checked as terminator. Semicolon-separated DN would cause extraction to include everything after CN= until end of string. GnuTLS normalizes to comma so low risk. |
| MUST | Whitespace may appear around separators | ⚠️ | No whitespace trimming | If GnuTLS emits `CN = value`, the `CN=` detection fails. GnuTLS does not emit spaces around `=` so low risk. |
| MUST | Attribute type prefix "oid." or "OID." must be accepted | ❌ | Not handled | Certificates with OID-form CN attribute types (unusual) would not have CN detected. |

## Non-Conformances

### NC-005: Hex Escape Sequences Not Decoded in CN Extraction
- **Clause:** §2.4 "the character is replaced by a backslash and two hex digits, which form a single byte in the code of the character"
- **Current behavior:** `nsd_gtls.c:908`: comment "hex escapes are not implemented." Code at line 912 appends the byte immediately following `\` as a literal. A CN with `CN=server\2Cexample` (`\2C` = escaped comma) would be truncated at what appears to be a comma.
- **Severity:** MEDIUM — GnuTLS may pre-decode some characters, partially mitigating this.
- **Fix:** After detecting `\`, check if next two bytes are hex digits; if so, decode to single byte. Otherwise use existing single-character escape handling.

### NC-006: CN Search Uses Unanchored Substring Scan
- **Clause:** §2.1, §2.3
- **Requirement:** CN attribute must be identified precisely as RDN attribute type, not as substring of another attribute type.
- **Current behavior:** `nsd_gtls.c:892` — `szDN[i] == 'C' && szDN[i+1] == 'N' && szDN[i+2] == '='`. Simple substring scan; would match `XCN=value` or a value containing literal string `CN=`. No anchoring to RDN boundary.
- **Severity:** LOW — GnuTLS normalizes DN output so first RDN starts at position 0.
- **Fix:** Restrict CN search to boundaries following `,` or start-of-string, require `CN=` to follow whitespace or comma.

## Conclusion
`gtlsGetCN` is a partial, best-effort RFC 2253 parser. Correct for simple ASCII CNs. Fails for DNs containing hex-escaped characters (NC-005). Theoretical false-positive risk from substring scan (NC-006). OpenSSL driver uses `X509_NAME_oneline` (`/type=value/` format) instead of RFC 2253 — not subject to these requirements but also cannot handle escape sequences.
