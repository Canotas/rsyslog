---
rfc: 5425
title: TLS Transport Mapping for Syslog
module: runtime/nsd_gtls.c, runtime/nsd_ossl.c, runtime/net_ossl.c, plugins/imtcp/imtcp.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 5425 Compliance Audit — nsd_gtls / nsd_ossl / imtcp

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 28
- **Compliant:** 17 | **Partial:** 7 | **Non-Compliant:** 4 | **N/A:** 0

## Clause-by-Clause Analysis

### §4.1 Port Assignment
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Informative | TCP port 6514 is default for syslog over TLS | ⚠️ | `imtcp.c:431–432` | rsyslog does NOT default to port 6514 when TLS is configured. Operators must manually specify 6514. |
| MUST | Transport sender = TLS client, transport receiver = TLS server | ✅ | `nsd_gtls.c:AcceptConnReq()`, `Connect()` | GnuTLS and OpenSSL session creation correctly assign client/server roles. |

### §4.2 Initiation
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MAY | Transport sender MAY send first message after TLS handshake completes | ✅ | `nsd_gtls.c:1984–1991` | Handshake (including peer auth) must complete before data flows. |
| MUST | Implementations MUST support TLS 1.2 (RFC 5246) | ❌ | `net_ossl.c:422–423` | **OpenSSL:** Only SSLv2/SSLv3 disabled; no `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`. TLS 1.0/1.1 not blocked. **GnuTLS:** `gnutls_set_default_priority()` without minimum version constraint. See NC-001. |
| SHOULD | TLS 1.3 SHOULD be supported | ✅ | `nsd_gtls.h:112–116` | GnuTLS and OpenSSL support TLS 1.3 by default in modern versions. |
| MUST | Mandatory cipher suite TLS_RSA_WITH_AES_128_CBC_SHA MUST be supported | ⚠️ | `nsd_gtls.c:1976`, `nsd_ossl.c:697–700` | Delegated to library defaults; typically included but not explicitly enforced. |

### §4.2.1 Certificate-Based Authentication
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Both sender and receiver MUST implement certificate-based authentication | ✅ | `nsd_gtls.c:gtlsChkPeerAuth()`, `nsd_ossl.c:osslChkPeerAuth()` | Both drivers implement full certificate validation and peer authentication. |
| SHALL | Certification path validation SHALL be implemented | ✅ | `nsd_gtls.c:1200–1265`, `net_ossl.c:338–344` | CA certificate loading and full chain validation via GnuTLS and OpenSSL. |
| SHALL | End-entity certificate fingerprint matching SHALL be implemented | ✅ | `nsd_gtls.c:940–976`, `net_ossl.c:699–750` | `gtlsChkPeerFingerprint()` and `net_ossl_peerfingerprint()` — SHA-1 and SHA-256 supported. |
| MUST | Implementations MUST provide means to generate key pair and self-signed cert | ❌ | Entire codebase | No built-in key pair or certificate generation. External tools required. See NC-003. |
| SHOULD | Implementations SHOULD record end-entity certificate for data correlation | ⚠️ | `nsd_gtls.c:298–380` | Certificate info extractable but no persistent structured recording per session. |

### §4.2.2 Certificate Fingerprints
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Client and server MUST expose cert fingerprints via management interface | ❌ | Entire codebase | Fingerprints computed internally but never exposed via management interface (impstats, REST, SNMP). See NC-004. |
| MUST | SHA-1 fingerprint MUST use ASCII label "sha-1" | ⚠️ | `nsd_gtls.c:960` | Label "SHA1" used (no hyphen, uppercase) instead of required "sha-1". See NC-005. |
| Format | Fingerprint MUST be `sha-1:E1:2D:...` colon-separated uppercase hex format | ⚠️ | `nsd_gtls.c:960–961`, `net_ossl.c:731` | Hex format appears correct; label "SHA1" rather than "sha-1" is non-compliant. |

### §4.2.3 Cryptographic Level
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Administrators SHOULD be able to select cipher suites and auth options | ✅ | `nsd_gtls.c:1576–1584`, `imtcp.c:646–647` | `gnutlsPriorityString` allows full GnuTLS priority configuration. |
| SHOULD | Security params of resumed sessions SHOULD be checked | ⚠️ | `nsd_ossl.c:435` | Session timeout limited to 30s; no explicit security-param re-check on resumption. |

### §4.3 Sending Data
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | All syslog messages MUST be sent as TLS application data | ✅ | `nsd_gtls.c:Send()`, `nsd_ossl.c:Send()` | `gnutls_record_send()` / `SSL_write()` produce TLS Application Data records. |
| NOTE | Multiple messages may share one TLS record | ✅ | `omfwd.c:sndBuf[16*1024]` | Buffer allows multiple framed messages per TLS record. |

### §4.3.1 Message Length
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Transport receiver MUST use message length to delimit syslog message | ✅ | `tcps_sess.c:424–432` | `iOctetsRemain` counter correctly counts down octet-counting framing. |
| MUST | Transport receiver MUST process messages ≤ 2048 octets | ✅ | `imtcp.c:728` | Default `maxFrameSize = 200000` — well above 2048. |
| SHOULD | Transport receiver SHOULD process messages ≤ 8192 octets | ✅ | `imtcp.c:728` | Default 200,000 bytes exceeds 8192. |

### §4.4 Closure
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Transport sender MUST send close_notify before closing connection | ⚠️ | `nsd_gtls.c:1377` | GnuTLS: `GNUTLS_SHUT_WR` sends close_notify but doesn't wait for peer reply. OpenSSL: `SSL_shutdown()` called once; may need second call for full bidirectional shutdown. |
| MUST | Transport receiver (TLS server) MUST attempt close_notify exchange | ❌ | `nsd_gtls.c:1381–1382` | When `bIsInitiator == false` (server side), `gnutls_bye()` is NOT called — goes directly to `gnutls_deinit()`. Server never sends close_notify. See NC-002. |

### §5 Security Policies
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Support cert fingerprint authorization | ✅ | `nsd_gtls.c:940–976`, `net_ossl.c:699–750` | Fingerprint-based peer authorization implemented. |
| MUST | Support certification path validation | ✅ | `net_ossl.c:338–344`, `nsd_gtls.c:1200–1265` | CA chain validation implemented in both drivers. |
| MUST | Support matching hostname against dNSName in SAN | ✅ | `nsd_gtls.c:1020–1090`, `nsd_ossl.c` | SAN matching implemented; `bSANpriority` controls SAN vs CN precedence. |
| SHOULD | Check common name (CN) portion | ✅ | `nsd_gtls.c:1080–1090` | CN matching implemented as fallback when SAN absent. |
| MUST | Support wildcards in dNSName | ✅ | `nsd_gtls.c:1030–1090` | Wildcard matching implemented in name-checking code. |
| MUST | Convert IDN to ACE format for comparison | ❌ | `nsd_gtls.c:1020–1090` | No Punycode/ACE conversion code found. See NC-006. |
| MUST | Abort TLS handshake if peer fails security policy | ✅ | `nsd_gtls.c:1158–1170`, `nsd_ossl.c:osslChkPeerAuth()` | Failed peer authorization causes `ABORT_FINALIZE()` which tears down session. |

## Non-Conformances

### NC-001: TLS Minimum Version Not Enforced (CRITICAL)
- **Clause:** §4.2 "Implementations MUST support TLS 1.2"
- **Current behavior:** OpenSSL (`net_ossl.c:422–423`): Only SSLv2/3 disabled; TLS 1.0/1.1 remain enabled. GnuTLS (`nsd_gtls.c:1976`): `gnutls_set_default_priority()` without minimum-version constraint.
- **Severity:** CRITICAL
- **Fix:** OpenSSL: add `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`. GnuTLS: use `gnutls_priority_set_direct()` with `:-VERS-TLS1.0:-VERS-TLS1.1`.

### NC-002: TLS Server Does Not Send close_notify (HIGH)
- **Clause:** §4.4 "The transport receiver (TLS server) MUST attempt to initiate close_notify exchange before closing."
- **Current behavior:** `nsd_gtls.c:1381–1382`: When `bIsInitiator == false` (server side), `gnutls_bye()` is not called. Server goes directly to `gnutls_deinit()` without sending close_notify.
- **Severity:** HIGH
- **Fix:** Call `gnutls_bye(pThis->sess, GNUTLS_SHUT_WR)` before `gnutls_deinit()` regardless of initiator role.

### NC-003: No Built-in Key Pair / Self-Signed Certificate Generation (MEDIUM)
- **Clause:** §4.2.1 "Both transport receiver and sender MUST provide means to generate key pair and self-signed certificate."
- **Current behavior:** No internal mechanism; users must use external tools (openssl, certtool).
- **Severity:** MEDIUM
- **Fix:** Implement utility using GnuTLS/OpenSSL APIs to generate key pair and self-signed cert on demand, or document as known deviation.

### NC-004: Certificate Fingerprints Not Exposed via Management Interface (MEDIUM)
- **Clause:** §4.2.2 "Both client and server MUST make certificate fingerprints available through a management interface."
- **Current behavior:** Fingerprints computed internally for peer validation but never exposed externally.
- **Severity:** MEDIUM
- **Fix:** Expose local certificate fingerprint via rsyslog impstats subsystem or log at startup.

### NC-005: SHA-1 Fingerprint Label Non-Compliant (LOW)
- **Clause:** §4.2.2 "MUST support SHA-1 with ASCII label 'sha-1'"
- **Current behavior:** `nsd_gtls.c:960`, `net_ossl.c:731` — label "SHA1" used instead of "sha-1".
- **Severity:** LOW
- **Fix:** Change "SHA1" to "sha-1" in `GenFingerprintStr()` / `net_ossl_genfingerprintstr()`.

### NC-006: No IDN-to-ACE Conversion (LOW)
- **Clause:** §5.2 "Conforming implementations MUST convert IDN to ACE format for comparisons."
- **Current behavior:** No Punycode/ACE conversion code in name-checking routines.
- **Severity:** LOW — only affects deployments using internationalized domain names.
- **Fix:** Apply `idn2_to_ascii_lz()` or equivalent before hostname comparisons.

### NC-007: Port 6514 Not Defaulted for TLS Listeners (LOW)
- **Clause:** §4.1 "TCP port 6514 has been allocated as the default port for syslog over TLS"
- **Current behavior:** imtcp defaults to 10514/514, not 6514.
- **Severity:** LOW — no protocol-level failure; operators must configure manually.
- **Fix:** Document clearly; consider warning when TLS used without port 6514.

## Conclusion
rsyslog's TLS implementation covers the core requirements: certificate-based authentication, fingerprint matching, SAN hostname validation, CN fallback, wildcard support, octet-counted framing over TLS, and configurable cipher suites. Critical gaps: TLS 1.0/1.1 not disabled in either driver (CRITICAL), GnuTLS server never sends close_notify (HIGH), no built-in certificate/key generation, no management interface for fingerprints, SHA-1 label format non-compliant.
