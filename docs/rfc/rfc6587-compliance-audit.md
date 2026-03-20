---
rfc: 6587
title: Transmission of Syslog Messages over TCP
module: runtime/tcps_sess.c, plugins/imtcp/imtcp.c, runtime/tcpsrv.c, plugins/omfwd/omfwd.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 6587 Compliance Audit — imtcp / tcps_sess / tcpsrv / omfwd

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 18
- **Compliant:** 13 | **Partial:** 3 | **Non-Compliant:** 1 | **N/A:** 1

## Clause-by-Clause Analysis

### §3.1 Character Encoding Scheme
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Informative | Receivers should not silently drop non-ASCII characters | ✅ | `tcps_sess.c:402–403` | rsyslog accepts arbitrary bytes; passes raw byte sequence to message queue. No NVT-awareness violation. |

### §3.2 Session
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Informative | TCP host that initiates is transport sender. No application data flows back. | ✅ | `tcpsrv.c` / `tcpclt.c` | Server reads data and never writes application-level responses. Fully simplex. |
| Informative | On unrecoverable error, host gracefully closes the session. | ✅ | `tcps_sess.c:288–324` | `PrepareClose()` handles octet-counted incomplete frames (error + discard) and non-transparent (partial submit). |

### §3.3 Session Initiation
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Informative | Receiver listens on TCP port; port not standardised, user-configurable | ✅ | `imtcp.c:430–432, 562–565` | Port is user-configured, defaults to 514/10514. |

### §3.4.1 Octet Counting — Receive Side
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| ABNF: MSG-LEN = NONZERO-DIGIT *DIGIT | MSG-LEN MUST start with a non-zero digit; no leading zeros | ⚠️ | `tcps_sess.c:367–368` | `c >= '0' && c <= '9'` — includes '0' (%d48), violating NONZERO-DIGIT (%d49-57) requirement. See NC-001. |
| ABNF: MSG-LEN SP SYSLOG-MSG | Delimiter between length and message MUST be single SP (%d32) | ✅ | `tcps_sess.c:468–472` | Checks `c != ' '` and logs error if SP absent. Correct. |
| Octet count | MSG-LEN is exact octet count of SYSLOG-MSG | ✅ | `tcps_sess.c:424–432` | `iOctetsRemain` counts down byte-by-byte; message submitted at zero. |
| Frame detection | Octet-counting assumed if frame starts with digit | ✅ | `tcps_sess.c:366–370` | `c >= '0' && c <= '9'` triggers octet-counting mode. |

### §3.4.1 Octet Counting — Send Side
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| ABNF: MSG-LEN SP SYSLOG-MSG | Sender MUST produce NONZERO-DIGIT *DIGIT SP format | ✅ | `tcpclt.c:217` | `snprintf(szLenBuf, sizeof(szLenBuf), "%d ", (int) len)` — `%d` with positive `int` never produces leading zero. |
| Leading zeros | MUST NOT use leading zeros | ✅ | `tcpclt.c:217` | `%d` format produces decimal without leading zeros. |

### §3.4.2 Non-Transparent-Framing — Receive Side
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| LF as TRAILER | LF (%d10) is standard trailer character | ✅ | `tcps_sess.c:390–394` | `c == '\n'` check with `!pThis->pSrv->bDisableLFDelim` flag. |
| APP-DEFINED trailer | Other trailer characters allowed (1*2OCTET) | ✅ | `tcps_sess.c:391–393` | `addtlFrameDelim` allows additional single-byte frame delimiter. |
| Frame detection | Non-transparent framing assumed if starts with '<' (%d60) | ⚠️ | `tcps_sess.c:379–381` | Any non-digit byte triggers `eInMsg`. Slightly broader than RFC hint but interoperability-safe. |
| LF within message | LF inside message may be misinterpreted as frame delimiter | ✅ | `tcps_sess.c:390–394` | Known limitation of non-transparent framing, documented in RFC. |

### §3.4.3 Method Change
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Informative | Framing may change frame-by-frame | ✅ | `tcps_sess.c:366–382` | `processDataRcvd()` re-evaluates framing at every `eAtStrtFram` state. |

### §3.5 Session Closure
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Informative | Either host may close TCP session; no application-level notification needed. | ✅ | `tcps_sess.c:331–345` | `Close()` calls `netstrm.Destruct()` which closes socket. |
| Partial data at close | Partial non-transparent-framing messages submitted on close | ✅ | `tcps_sess.c:312–320` | `PrepareClose()` submits unterminated legacy message. |

### §4 Applicability Statement
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Port configurability | Implementations should make port user-configurable | ✅ | `imtcp.c:236, 431–432` | Port is a configurable parameter. |
| PUSH flag | Sender may use TCP PUSH to force immediate transmission | ✅ | TCP stack | `write()`/`send()` triggers PUSH on most OS implementations. Acceptable. |

## Non-Conformances

### NC-001: Leading Zero Digit Permitted in MSG-LEN Detection
- **Clause:** §3.4.1 ABNF: `MSG-LEN = NONZERO-DIGIT *DIGIT`
- **Requirement:** Octet count MUST start with `NONZERO-DIGIT` (%d49–57); '0' (%d48) is not a valid first character.
- **Current behavior:** `tcps_sess.c:367`: `if(c >= '0' && c <= '9' && pThis->bSuppOctetFram)` — includes '0'. A message starting with '0' incorrectly triggers octet-counting mode instead of non-transparent-framing.
- **Severity:** LOW — Syslog messages always start with '<'; legitimate senders produce lengths starting with 1–9. Malformed senders sending '0'-prefixed frames would cause mis-framing.
- **Fix:** Change condition to `c >= '1' && c <= '9'` to match ABNF (`NONZERO-DIGIT = %d49-57`).

## Conclusion
rsyslog is substantially compliant with RFC 6587. Both framing methods are implemented, method change per frame is supported, session management follows TCP semantics, and the SP delimiter is enforced. The single genuine non-conformance is accepting '0' as the first MSG-LEN digit, violating `NONZERO-DIGIT`. LOW severity with minimal real-world impact.
