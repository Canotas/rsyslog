---
rfc: 2268
title: A Description of the RC2(r) Encryption Algorithm
module: runtime/libgcry.c
status: COMPLIANT
date: 2026-03-20
---

# RFC 2268 Compliance Audit — libgcry.c

## Summary
- **Status:** COMPLIANT (with security advisory)
- **Total clauses checked:** 3
- **Compliant:** 3 | **Partial:** 0 | **Non-Compliant:** 0 | **N/A:** 0

## Scope Note
RFC 2268 is an **Informational** (not Standards Track) memo that documents the RC2 encryption algorithm. It defines no MUST/SHOULD/MAY normative requirements for implementors — it only describes the algorithm. rsyslog's `libgcry.c` references RC2 in its cipher algorithm mapping table (`rsgcryAlgoname2Algo`), used by rsyslog's log-file encryption feature (`rscrypt`), not by the TLS subsystem.

## Clause-by-Clause Analysis

### RFC 2268 Algorithm Identification
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| INFORMATIONAL | RC2 algorithm identification | ✅ | `libgcry.c:76` — `if(!strcmp((char*)algoname, "RFC2268_40")) return GCRY_CIPHER_RFC2268_40;` | Correctly maps user-facing name `RFC2268_40` to `GCRY_CIPHER_RFC2268_40`. This is the 40-bit effective key length variant documented in RFC 2268. |
| INFORMATIONAL | RC2 usage in TLS cipher suite | ✅ | RC2 is NOT used in TLS negotiation | `libgcry.c` is a log-file encryption provider, separate from GnuTLS/OpenSSL TLS drivers. No reference to RC2 in `nsd_gtls.c` or `nsd_ossl.c`. |
| SECURITY | RC2 should not be default cipher | ✅ | RC2 not default | Must be explicitly selected by name via configuration. The mapping table is a user-choice registry. |

## Security Advisory
RFC 2268 is Informational with no normative requirements. However, RC2/40-bit is **cryptographically broken** and should be considered for removal or a deprecation warning when selected:
- `GCRY_CIPHER_RFC2268_40` uses only **40 effective key bits** — equivalent to 5 bytes — trivially brute-forceable.
- `tools/rscryutil.rst:132` lists `RFC2268_40` as a supported cipher without a deprecation notice.
- **Recommended action:** Emit `LogMsg(LOG_WARNING)` when `RFC2268_40` is selected, analogous to how GnuTLS's `gnutls_certificate_verify_peers2` flags insecure algorithms.

## Conclusion
RFC 2268 compliance is achieved: algorithm correctly identified via `GCRY_CIPHER_RFC2268_40`, not a default, and not part of TLS negotiation. Since RFC 2268 is Informational with no normative requirements, the implementation status is COMPLIANT. The only action item is a non-RFC security advisory to add a deprecation warning for RC2 usage.
