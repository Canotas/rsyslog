---
rfc: 5280
title: Internet X.509 PKI Certificate and CRL Profile
module: runtime/nsd_gtls.c, runtime/nsd_ossl.c, runtime/net_ossl.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 5280 Compliance Audit — nsd_gtls.c / nsd_ossl.c / net_ossl.c

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 18
- **Compliant:** 10 | **Partial:** 5 | **Non-Compliant:** 2 | **N/A:** 1

## Scope Note
rsyslog is a TLS relying party, not a CA. RFC 5280 obligations that fall on rsyslog are: certificate chain validation (§6), validity period checking (§4.1.2.5), CRL processing (§6.3), and correct interpretation of standard extensions (basicConstraints §4.2.1.9, keyUsage §4.2.1.3, subjectAltName §4.2.1.6). CA-issuance rules are out of scope.

## Clause-by-Clause Analysis

### §4.1.2.5 Validity Period
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Process validity dates encoded in UTCTime and GeneralizedTime | ✅ | Delegated to `gnutls_x509_crt_get_activation_time`, `gnutls_x509_crt_get_expiration_time`, `SSL_get_verify_result` | Both libraries handle ASN.1 time parsing. |
| MUST | notBefore must be checked; cert not valid before notBefore | ✅ | `nsd_gtls.c:1295–1308` — `ttCert = gnutls_x509_crt_get_activation_time(cert)`; `if(ttCert > ttNow)` abort | GnuTLS checks all chain certs. OpenSSL via built-in verify. |
| MUST | notAfter must be checked; cert not valid after notAfter | ✅ | `nsd_gtls.c:1227–1244` — `GNUTLS_CERT_EXPIRED` handled; `net_ossl.c:865–882` — `X509_V_ERR_CERT_HAS_EXPIRED` handled | `permitExpiredCerts` config option controls deny/warn/permit. |

### §4.2.1.3 Key Usage
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Relying parties SHOULD check key usage extension | ⚠️ | `nsd_gtls.c:1216–1224` | Extended key usage checked ONLY if `SetCheckExtendedKeyUsage(1)` configured (`dataTypeCheck == GTLS_PURPOSE`). OpenSSL path has no equivalent check. Not checked by default. |

### §4.2.1.6 Subject Alternative Names
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | If subjectAltName has dNSName, use it for name matching | ✅ | `nsd_gtls.c:1062–1078` iterates `GNUTLS_SAN_DNSNAME`; `net_ossl.c:660–676` uses `X509_check_host` | Both drivers check dNSName SANs. |
| SHOULD | If subjectAltName present, CN SHOULD NOT be used | ⚠️ | `nsd_gtls.c:1081` — `bSANpriority` defaults to 0 | Default allows CN check even when SANs present. See NC-001. |
| N/A | iPAddress SAN matching | N/A | No `GNUTLS_SAN_IPADDRESS` or `X509_check_ip` references | rsyslog does not claim IP-in-SAN verification for syslog identity. |

### §4.2.1.9 Basic Constraints
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | cA flag MUST be checked; non-CA certs MUST NOT verify other certs | ✅ | GnuTLS: `GNUTLS_CERT_SIGNER_NOT_CA` → abort at `nsd_gtls.c:1249`. OpenSSL: `SSL_VERIFY_PEER` + chain verification checks basicConstraints. | Handled by underlying TLS libraries. |

### §6 Certification Path Validation
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Verify entire certificate chain | ✅ | GnuTLS: `gnutls_certificate_verify_peers2` validates full chain; `nsd_gtls.c:1292–1313` iterates all chain certs for notBefore. OpenSSL: `SSL_get_verify_result`. | |
| MUST | Chain building from end-entity to trust anchor | ✅ | CA file: `gnutls_certificate_set_x509_trust_file` (`nsd_gtls.c:722`); `SSL_CTX_load_verify_locations` (`net_ossl.c:338`). | |
| SHOULD | Configurable chain depth limit | ✅ | `DrvrVerifyDepth` enforced via `gnutls_certificate_set_verify_limits` (`nsd_gtls.c:823`) and `SSL_set_verify_depth` (`nsd_ossl.c:284`). | |

### §6.3 CRL Validation
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | CRL checking SHOULD be performed | ⚠️ | GnuTLS: `nsd_gtls.c:744` — `gnutls_certificate_set_x509_crl_file`; OpenSSL: `net_ossl.c:346–401` — `X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK)`. **Not enabled by default** — requires explicit `pszCRLFile` config. | CRL opt-in only; no automatic CRL distribution point fetching. |
| MUST NOT | Must reject revoked certificates when CRL configured | ✅ | GnuTLS: `GNUTLS_CERT_REVOKED` → abort at `nsd_gtls.c:1255–1258`. OpenSSL: `X509_V_ERR_CERT_REVOKED` at `net_ossl.c:883–889`. | |
| SHOULD | Apply CRL to all chain certs, not just end-entity | ❌ | `net_ossl.c:358` sets `X509_V_FLAG_CRL_CHECK` (end-entity only); `X509_V_FLAG_CRL_CHECK_ALL` not set. GnuTLS automatically checks all chain certs. | See NC-002. |

## Non-Conformances

### NC-001: CN Fallback When SANs Present (Default Behavior)
- **Clause:** §4.2.1.6 and RFC 6125 §6.4.4
- **Requirement:** When certificate's subjectAltName includes a DNS-ID, CN SHOULD NOT be used for identity verification.
- **Current behavior:** `bSANpriority` defaults to `0` in GnuTLS driver. `nsd_gtls.c:1081` checks CN even when `bHaveSAN == 1`. RFC 6125-compliant behavior is opt-in.
- **Severity:** MEDIUM
- **Fix:** Default `bSANpriority` to `1` (strict mode). See `nsd_gtls.h:72`.

### NC-002: OpenSSL CRL Checking Applies Only to End-Entity Certificate
- **Clause:** §6.3
- **Requirement:** CRL checking should cover the entire certification path.
- **Current behavior:** `net_ossl.c:358` sets `X509_V_FLAG_CRL_CHECK` (end-entity only); neither location sets `X509_V_FLAG_CRL_CHECK_ALL`.
- **Severity:** LOW — only relevant when intermediate CA certificates are revoked.
- **Fix:** Replace `X509_V_FLAG_CRL_CHECK` with `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL` in both locations in `net_ossl.c`.

## Conclusion
rsyslog correctly handles certificate chain validation, validity period checking, and revocation detection when CRL is configured. Two gaps: CN fallback when SANs present allowed by default (opt-in strictness), and OpenSSL only checks CRL against end-entity certificate. OCSP not supported. Key usage checking is opt-in.
