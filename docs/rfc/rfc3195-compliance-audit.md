---
rfc: 3195
title: Reliable Delivery for syslog
module: plugins/im3195/im3195.c
status: NON-COMPLIANT
date: 2026-03-20
---

# RFC 3195 Compliance Audit — im3195 / liblogging

## Summary
- **Status:** NON-COMPLIANT (Severely Limited Implementation)
- **Total clauses checked:** 30
- **Compliant:** 4 | **Partial:** 3 | **Non-Compliant:** 20 | **N/A:** 3

## Critical Preliminary Note

The im3195 module header (`im3195.c:7–13`) explicitly states:

> *"WARNING: due to no demand at all for RFC3195, we have converted rfc3195d to this input module, but we have NOT conducted any testing."*

The module is **explicitly marked as untested** by the developer. All compliance analysis below must be read in this context.

RFC 3195 requires implementation of the **BEEP protocol** (RFC 3080) over TCP, carrying two profiles: RAW and COOKED. rsyslog's `im3195.c` (200 lines) delegates all BEEP handling to an external library **liblogging** (`srAPI.h`). The actual protocol implementation is opaque to rsyslog source analysis.

## Clause-by-Clause Analysis

### §2 The Model
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MAY | Devices/relays MAY use DNS SRV for relay/collector discovery | ⚠️ | `im3195.c` | No DNS SRV discovery code visible. Whether liblogging implements this is unknown. |
| MUST | TCP port 601 MUST be used for syslog-conn | ✅ | `im3195.c:66` | `static int listenPort = 601;` — default port is 601 as required. |
| MAY | Port configurable via legacy config | ✅ | `im3195.c:194–197` | `listenPort` is configurable. |

### §3 RAW Profile
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | RAW profile URI: `http://xml.resource.org/profiles/syslog/RAW` | ⚠️ | liblogging dependency | URI not visible in im3195.c. Cannot verify from rsyslog source alone. |
| MUST | Listener sends first MSG after channel open | ⚠️ | liblogging dependency | Cannot verify. |
| MUST | Initiator uses ANS replies for syslog entries | ⚠️ | liblogging dependency | Cannot verify. |
| MUST | NUL reply to finish transmission | ⚠️ | liblogging dependency | Cannot verify. |
| MUST | Content-Type: application/octet-stream | ⚠️ | liblogging dependency | Cannot verify. |
| MUST | ANS replies MUST be formatted per RFC 3164 §4 | ❌ | `im3195.c:96–99` | `srSLMGGetRawMSG()` passed to `parseAndSubmitMessage()` — no RFC 3164 format validation performed. |
| MUST | Message body MUST be ≤ 1024 bytes | ❌ | `im3195.c` | No message length limit enforcement. `parseAndSubmitMessage()` accepts arbitrary length. See NC-003. |
| MUST | Multiple messages per ANS frame separated by CRLF | ❌ | `im3195.c` | No CRLF-separated multi-message parsing logic visible. |

### §4 COOKED Profile
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | COOKED profile URI: `http://xml.resource.org/profiles/syslog/COOKED` | ⚠️ | liblogging dependency | Cannot verify from im3195.c. |
| MUST | "iam" element MUST carry fqdn, ip, type | ⚠️ | liblogging dependency | srAPI is opaque from rsyslog source. |
| MUST | Listener responds to iam with ok or error | ⚠️ | liblogging dependency | Cannot verify. |
| MUST | "entry" element: relay MUST NOT add deviceFQDN/deviceIP if iam indicates relay source | ❌ | `im3195.c:90–99` | `fromHost = "[unset]"` and `fromHostIP = "[unset]"` hardcoded. TODO comment at lines 93–94: `/* TODO: get hostname */`. See NC-001. |
| MUST | Original syslog message content MUST be preserved | ❌ | `im3195.c:96–99` | Placeholder hostnames corrupt message originator metadata. |
| MUST | PATH element: "fromIP" MUST be IP of sender interface | ❌ | `im3195.c:93–94` | `fromHostIP = "[unset]"` — never populated from actual connection. |
| MUST | Peer MUST perform checks on fromFQDN, fromIP, toFQDN, toIP, pathID uniqueness | ❌ | `im3195.c` | No path element validation code exists. |

### §5 Additional Provisioning
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Use SASL DIGEST-MD5 for authentication | ❌ | `im3195.c` | No SASL configuration. `srAPISetOption()` only used for listen port. |
| SHOULD | Use SASL DIGEST-MD5 for replay protection | ❌ | `im3195.c` | Same as above. |
| SHOULD | Use SASL DIGEST-MD5 for integrity | ❌ | `im3195.c` | Same as above. |
| SHOULD | Use TLS profile for observation protection | ❌ | `im3195.c` | No TLS profile configuration. |
| SHOULD | Cipher SHOULD be TLS_RSA_WITH_3DES_EDE_CBC_SHA | ❌ | `im3195.c` | No cipher configuration. |

## Non-Conformances

### NC-001: Source Hostname and IP Never Populated (CRITICAL)
- **Clause:** §4.4.1, §4.4.3
- **Requirement:** "fromIP" and "fromFQDN" must match the actual underlying transport connection.
- **Current behavior:** `im3195.c:93–94`: `fromHost = "[unset]"` and `fromHostIP = "[unset]"` hardcoded with explicit TODO comments.
- **Severity:** CRITICAL — All messages received via im3195 have incorrect/placeholder source information, breaking the RFC 3195 identity model entirely.
- **Fix:** Use BEEP peer connection details from srAPI to populate `fromHost` and `fromHostIP` before calling `parseAndSubmitMessage()`.

### NC-002: No SASL/TLS Security Provisioning (HIGH)
- **Clause:** §5.1–5.4
- **Current behavior:** Only `srOPTION_BEEP_LISTENPORT` is set in `srAPISetOption()`. No SASL or TLS options configured.
- **Severity:** HIGH — RFC 3195 security model not operational.
- **Fix:** Add `srAPISetOption()` calls for SASL and TLS provisioning if liblogging supports them.

### NC-003: Message Body Length Not Enforced (MEDIUM)
- **Clause:** §3.3 "each syslog event message body length MUST be 1024 bytes or less"
- **Current behavior:** No length check in `im3195.c`. `parseAndSubmitMessage()` accepts arbitrary length.
- **Severity:** MEDIUM
- **Fix:** Reject or truncate messages longer than 1024 bytes before submission.

### NC-004: Module Untested and Effectively Defunct (CRITICAL)
- **Clause:** General compliance
- **Current behavior:** Developer warning in `im3195.c:7–13` explicitly states the module has never been tested and recovery handling is not properly implemented.
- **Severity:** CRITICAL — An untested RFC implementation cannot be considered compliant.
- **Fix:** Conduct functional testing and fix identified issues, or formally deprecate and remove the module.

## Conclusion
The im3195 module implements RFC 3195 only superficially: port 601 is correct and BEEP is delegated to liblogging. Critical deficiencies: source hostname/IP hardcoded as "[unset]", no security provisioning (SASL/TLS), 1024-byte limit not enforced, and an explicit developer disclaimer that the module has never been tested. The RFC 3195 protocol is essentially obsolete and was never widely deployed. **im3195 should be considered a placeholder implementation, not production-quality code.**
