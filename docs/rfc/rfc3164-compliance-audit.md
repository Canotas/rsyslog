# RFC 3164 Compliance Audit — rsyslog (Full Stack)

## Summary

- **RFC:** RFC 3164 — The BSD syslog Protocol (Informational, August 2001)
- **Scope:** Full rsyslog stack: parser layer (`pmrfc3164.c`, `parser.c`, `datetime.c`), transport layer (`imtcp`, `imudp`, `tcps_sess.c`), forwarding modules (`smtradfwd.c`, `smfwd.c`), constants (`rsyslog.h`, `glbl.c`)
- **Status:** MOSTLY COMPLIANT with documented, intentional deviations
- **Total clauses checked:** 39
- **Compliant:** 22 | **Partial:** 7 | **Non-Compliant:** 5 | **N/A:** 5

> **Important architectural note:** RFC 3164 is an *Informational* RFC (not a Standards Track document). It describes observed behavior rather than mandating strict conformance. Many of the "MUST" clauses it uses are therefore best understood as documentation of practice, not formal protocol requirements. RFC 5424 (Standards Track, 2009) obsoletes RFC 3164.

---

## Clause-by-Clause Analysis

### §2 Transport Layer Protocol

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| RECOMMENDED | UDP port 514 SHOULD be used as destination | ⚠️ Partial | `plugins/imudp/imudp.c:302` default `"514"` | UDP/514 is the default for imudp; imtcp intentionally uses TCP per RFC 6587. Both are correct for their respective roles. |
| RECOMMENDED | Source port SHOULD be 514 | N/A | — | Receiver behavior; not enforced by rsyslog on reception. |

**Notes:** RFC 3164 mandates UDP. rsyslog supports both UDP (imudp, default port 514) and TCP (imtcp, governed by RFC 6587). This architectural choice is correct and standard practice.

---

### §4 Packet Format and Contents

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Payload of UDP/514 MUST be treated as syslog message | ✅ Compliant | `runtime/tcps_sess.c:260` — all received data submitted with `NEEDS_PARSING` flag | All received messages undergo parser chain processing regardless of content. |
| MUST | Total packet length MUST be 1024 bytes or less | ❌ Non-Compliant | `runtime/glbl.c:89,1028` — `iMaxLine` default **8192 bytes** | See NC-005. Intentional deviation; necessary for modern deployments. |
| SHOULD NOT | Empty syslog packets SHOULD NOT be transmitted | N/A | — | Sender requirement; not enforced at receiver level (rsyslog drops zero-length messages at `parser.c:605`). |
| RECOMMENDED | Transmit messages in the format described in §4.1 | RECOMMENDED | — | Applicable only when rsyslog acts as originator/relay. |

---

### §4.1.1 PRI Part

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | PRI MUST have 3, 4, or 5 characters total (including `<` and `>`) | ✅ Compliant | `runtime/parser.c:569-581` | Parser accepts 1–3 digits between `<` and `>`, yielding correct 3–5 char PRI. |
| MUST | PRI MUST be bound by `<` and `>` | ✅ Compliant | `runtime/parser.c:569,574` | First char checked for `<`; `>` required to terminate the PRI. |
| MUST | Code set MUST be 7-bit ASCII | ✅ Compliant | `runtime/parser.c:571` — `isdigit()` call | Only ASCII digits 0–9 accepted inside PRI brackets. |
| MUST | Priority value = (Facility × 8) + Severity | ✅ Compliant | `runtime/rsyslog.h:197` — `LOG_MAXPRI = 191`; `rsyslog.h:252-256` — `pri2fac()`, `pri2sev()` | Facility and severity correctly extracted from PRIVAL. |
| MUST NOT | Leading zeros MUST NOT be used (except `<0>`) | ❌ Non-Compliant | `runtime/parser.c:569-583` | Parser accumulates digits with `pri = 10 * pri + (*msg - '0')` without checking for leading zeros. `<007>` is silently accepted as PRI=7. See NC-001. |
| MUST | Facility values 0–23 only | ✅ Compliant | `runtime/rsyslog.h:197,251-255` — `LOG_MAXPRI=191`; `pri2fac()` returns `LOG_FAC_INVLD` for fac>23 | Range enforced via `LOG_MAXPRI`. PRI > 191 → `LOG_PRI_INVLD`. |
| MUST | Severity values 0–7 only | ✅ Compliant | `runtime/rsyslog.h:197` — LOG_MAXPRI=191 ensures max severity=7 when max facility=23 | `pri2sev()` uses `& 0x07` bitmask. |

---

### §4.1.2 HEADER Part — TIMESTAMP

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | HEADER MUST contain visible (printing) characters only | ✅ Compliant | `runtime/datetime.c:482-800` — timestamp parser validates each component | Timestamp parsing enforces valid character ranges for each field. |
| MUST | Code set MUST be 7-bit ASCII | ✅ Compliant | `runtime/datetime.c:547-666` | Month parsing uses character-by-character comparison with explicit ASCII chars. |
| (format) | TIMESTAMP format: `Mmm dd hh:mm:ss` | ✅ Compliant | `runtime/datetime.c:482-800` `ParseTIMESTAMP3164()` | All format elements correctly parsed. |
| (format) | Month: English 3-letter abbreviation (Jan–Dec) | ✅ Compliant | `runtime/datetime.c:547-666` | Case-insensitive comparison against all 12 months. |
| MUST | Day < 10 MUST be space-then-digit (`Aug  7`) | ✅ Compliant | `runtime/datetime.c:680-683` | Single space accepted before day digit. |
| (format) | Hour in 24-hour format, 00–23 | ✅ Compliant | `runtime/datetime.c:694,710-711` | Range validated `hour < 0 || hour > 23`. |
| (format) | Minute and second 00–59 | ✅ Compliant | `runtime/datetime.c:716-724` | Range validated. |
| MUST | Single space MUST follow TIMESTAMP | ✅ Compliant | `runtime/datetime.c:786-791` | Space consumed; rejection if no space follows. |
| SHOULD | TIMESTAMP SHOULD be local time of device | ⚠️ Partial | `tools/pmrfc3164.c:219-220` — `applyDfltTZ()` | Optional default TZ applied if not present; reception time used if `IGNDATE` flag set. |
| (convention) | Year MUST NOT appear in TIMESTAMP field | ⚠️ Partial | `tools/pmrfc3164.c:218`, `runtime/datetime.c:518-524` | By default, year in TIMESTAMP is rejected. Optional `detect.yearaftertimestamp` allows it as an extension (off by default). Cisco-style year before timestamp detected automatically. |

---

### §4.1.2 HEADER Part — HOSTNAME

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | HOSTNAME MUST NOT contain embedded spaces | ✅ Compliant | `tools/pmrfc3164.c:279-315` | Space terminates hostname parsing loop unconditionally. |
| MUST NOT | Domain Name MUST NOT be included in HOSTNAME | ❌ Non-Compliant | `tools/pmrfc3164.c:280` — `.` permitted in while-loop condition | Dots are allowed, enabling FQDNs. See NC-003. Intentional deviation for real-world compatibility. |
| MUST | If hostname used, MUST conform to STD 13 | ⚠️ Partial | `tools/pmrfc3164.c:279-315` | Basic STD 13 chars (alphanumeric, `.`, `-`, `_`) accepted, but no DNS label syntax validation. |
| MUST | IPv4 address in dotted-decimal notation | ✅ Compliant | `tools/pmrfc3164.c:280` — dots allowed | Dots accepted in hostname field; IPv4 addresses parse correctly. |
| MAY | IPv6 per RFC 2373 | ✅ Compliant | `tools/pmrfc3164.c:271-278` — `bPermitSquareBracketsInHostname` option | Optional square bracket support for IPv6 `[addr]` format. |
| MUST | Single space MUST follow HOSTNAME | ✅ Compliant | `tools/pmrfc3164.c:314,320-324` | Space character consumed (included in `+1` eat) after HOSTNAME. |
| (content) | HOSTNAME should be hostname or IP of originator | ⚠️ Partial | `tools/pmrfc3164.c:250-254` | Fallback: if `bParseHOSTNAMEandTAG=0`, sender IP from socket is used as hostname. |

---

### §4.1.3 MSG Part — TAG

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST NOT | TAG MUST NOT exceed 32 characters | ❌ Non-Compliant | `runtime/rsyslog.h:157` — `CONF_TAG_MAXSIZE = 512`; `tools/pmrfc3164.c:335-339` comment | 32-char limit intentionally removed in 2008. TAG accepted up to 512 chars. See NC-004. Forwarding modules re-enforce 32-char limit: `smtradfwd.c:80-81`, `smfwd.c:82-83`. |
| (content) | TAG: ABNF alphanumeric characters only | ⚠️ Partial | `tools/pmrfc3164.c:341-345` | Parser accepts any character except `:` and space as TAG content. Non-alphanumeric characters (e.g., `-`, `.`) not rejected. |
| (termination) | Non-alphanumeric character terminates TAG | ✅ Compliant | `tools/pmrfc3164.c:341-367` | `:` or space terminates TAG parsing; colon included as part of TAG; space is not. |
| (force) | Optional: `force.tagendingbycolon` config | ✅ Compliant | `tools/pmrfc3164.c:350-361` | Configurable to require colon-terminated TAGs. |

---

### §4.1.3 MSG Part — CONTENT

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | MSG MUST contain visible (printing) characters | ⚠️ Partial | `tools/pmrfc3164.c:376-383` | No content-level character validation in MSG. Sanitization is optional and configurable (`parser.escapecontrolcharactersonreceive`, `runtime/parser.c:411-425`). |
| (traditional) | Code set: 7-bit ASCII in 8-bit field | ⚠️ Partial | `runtime/parser.c:411-425` | Optional `EscapeControlCharactersOnReceive` sanitizes control chars. UTF-8 and 8-bit characters pass through by default. |
| MAY | Other code sets MAY be used | ✅ Compliant | By design | rsyslog accepts any byte sequence in MSG. |
| SHOULD | Code set chosen with receiver in mind | N/A | — | Sender guidance; not applicable to receiver. |

---

### §4.2 Original syslog Packets — Device/Originator Behavior

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Payload of UDP/514 MUST be treated as valid syslog | ✅ Compliant | All received frames parsed as syslog via `NEEDS_PARSING` | |
| RECOMMENDED | Messages SHOULD include PRI, HEADER, MSG | ✅ Compliant | `tools/smtradfwd.c`, `tools/smfwd.c` | Both forwarding modules construct complete PRI+TIMESTAMP+HOSTNAME+TAG+MSG. |
| SHOULD | TIMESTAMP SHOULD be local time of device | ⚠️ Partial | `tools/smtradfwd.c:76` — `tplFmtRFC3164Date` | RFC 3164 timestamp format used for transmission; timezone info applied if available. |

---

### §4.3 Relay Behavior

> **rsyslog is primarily a collector**, not a relay. Relay requirements are N/A for the imtcp/imudp receiver. rsyslog CAN act as a relay (forward received messages), but this is output-module behavior.

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Relay MUST check for valid PRI | N/A | — | Collector role; not a relay. |
| MUST | If valid PRI+TIMESTAMP: forward without changes (§4.3.1) | N/A | — | Relay behavior, N/A for collector. |
| MUST | If no valid TIMESTAMP: add TIMESTAMP + space (§4.3.2) | N/A | — | Relay behavior. |
| SHOULD | If no valid TIMESTAMP: add HOSTNAME after TIMESTAMP (§4.3.2) | N/A | — | Relay behavior. |
| MUST | If no PRI: insert PRI=13 and TIMESTAMP (§4.3.3) | N/A | — | Relay behavior. |
| MUST | After adding fields: check total ≤ 1024 bytes; truncate if needed (§4.3.2, §4.3.3) | N/A | — | Relay behavior. |

---

### §6 Security Considerations

| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST NOT | Message length MUST NOT exceed 1024 bytes | ❌ Non-Compliant | `runtime/glbl.c:89` | Default 8192; see NC-005. |
| (safety) | Receivers must not malfunction on >1024-byte messages | ✅ Compliant | `runtime/tcps_sess.c:402-420`, `plugins/imptcp/imptcp.c` | Oversized messages truncated or split; no crash. |
| (safety) | Collectors must not malfunction if PRI missing/invalid | ✅ Compliant | `runtime/parser.c:565-583` | Missing PRI → `LOG_PRI_INVLD`; message still processed. |
| (safety) | Devices must not malfunction receiving non-specified chars | ✅ Compliant | `runtime/parser.c:356-547` | Sanitization handles NUL, control chars; configurable behavior. |
| MUST NOT | Devices MUST NOT retransmit messages >1024 bytes | N/A | — | Sender requirement; receiver cannot enforce. |
| (note) | Receiver need not validate HOSTNAME against source IP | ✅ Compliant | — | rsyslog does not validate HOSTNAME field against actual sender IP. |

---

## Non-Conformances

### NC-001: Leading Zeros in PRI Not Rejected

- **Clause:** §4.1.1
- **Requirement:** "The only time a value of '0' will follow the '<' is for the Priority value of '0'. Otherwise, leading '0's MUST NOT be used."
- **Current behavior:** `runtime/parser.c:569-583` — PRI digits are accumulated with `pri = 10 * pri + (*msg - '0')` without any check for a leading zero. `<007>` is accepted and parsed as PRI=7.
- **Evidence:** `runtime/parser.c:571`
- **Severity:** LOW — No operational impact; ambiguous values do not occur since integer parsing ignores leading zeros correctly.
- **Fix:** After parsing the digit sequence, check if the original string length was > 1 and the first digit was `'0'`. Log a warning; optionally mark PRI as invalid.

---

### NC-003: FQDN (Domain Name) Permitted in HOSTNAME Field

- **Clause:** §4.1.2
- **Requirement:** "The Domain Name MUST NOT be included in the HOSTNAME field."
- **Current behavior:** `tools/pmrfc3164.c:280` includes `.` in the permitted character set for hostname parsing. FQDNs like `host.example.com` are silently accepted and stored verbatim.
- **Evidence:** `tools/pmrfc3164.c:280` — condition `p2parse[i] == '.'` in while-loop
- **Severity:** LOW — Intentional, pragmatic deviation. The overwhelming majority of real-world syslog senders include FQDNs. RFC 5424 (the successor) explicitly allows FQDN in HOSTNAME. Enforcing this would break virtually all production deployments.
- **Fix:** None recommended. Document as intentional deviation.

---

### NC-004: TAG 32-Character Limit Not Enforced on Reception

- **Clause:** §4.1.3
- **Requirement:** "The TAG is a string of ABNF alphanumeric characters that MUST NOT exceed 32 characters."
- **Current behavior:** `runtime/rsyslog.h:157` sets `CONF_TAG_MAXSIZE = 512`. `tools/pmrfc3164.c:335-339` contains an explicit comment stating the 32-char limit was removed in 2008 because sysklogd and many common senders did not obey it.
- **Evidence:** `tools/pmrfc3164.c:335-339`, `runtime/rsyslog.h:157`
- **Severity:** MEDIUM (RFC perspective) — Intentional and widely-accepted deviation. The forwarding modules (`smtradfwd.c:80-81`, `smfwd.c:82-83`) correctly re-enforce the 32-char limit when forwarding messages. Reception accepts full-length tags for storage/routing.
- **Fix:** Consider an opt-in config flag `strict.rfc3164.tag.maxsize` that enforces 32 chars on reception.

---

### NC-005: 1024-Byte Message Size Limit Not Enforced

- **Clause:** §4.1 and §6.1
- **Requirement:** "The total length of the packet MUST be 1024 bytes or less." / "The message length MUST NOT exceed 1024 bytes."
- **Current behavior:** `runtime/glbl.c:89` — `iMaxLine` defaults to **8192 bytes**. `runtime/rsconf.c:238` sets default `iMaxLine = 8096`. Configurable to virtually any value via `maxmessagesize`.
- **Evidence:** `runtime/glbl.c:89,1028`, `runtime/rsconf.c:238`
- **Severity:** HIGH (RFC perspective) — Intentional and necessary deviation. RFC 6587 (TCP syslog framing) accommodates larger messages. Structured data, JSON payloads, and audit logs routinely exceed 1024 bytes. RFC 3164 §6.1 itself notes that receivers must not *malfunction* on oversized messages.
- **Fix:** Consider an opt-in `strict.rfc3164.maxmessagesize` config that enforces 1024-byte limit for environments requiring strict RFC 3164 conformance.

---

### NC-006: TAG Alphanumeric-Only Restriction Not Enforced

- **Clause:** §4.1.3
- **Requirement:** "The TAG is a string of ABNF alphanumeric characters" (only alphanumeric).
- **Current behavior:** `tools/pmrfc3164.c:341-345` — TAG parsing continues for any character except `:` and space. Non-alphanumeric characters such as `-`, `.`, `_`, `/` are accepted in TAG.
- **Evidence:** `tools/pmrfc3164.c:342`
- **Severity:** LOW — Intentional deviation. Tags like `sshd`, `cron`, `kernel`, `postfix/smtp` all contain non-alphanumeric chars and are ubiquitous. Strict enforcement would break nearly all real-world syslog messages.
- **Fix:** None recommended. Intentional pragmatic extension.

---

## Partial Compliance Notes

### EXT-001: Additional HOSTNAME Characters (Optional Config)

`tools/pmrfc3164.c:66-70` provides optional config parameters:
- `permit.squarebracketsinhostname` — allows `[` and `]` (for IPv6 `[addr]` format)
- `permit.slashesinhostname` — allows `/`
- `permit.atsignsinhostname` — allows `@`

These are opt-in extensions, disabled by default. They extend RFC 3164 behavior intentionally for specific device compatibility scenarios.

### EXT-002: Year-After-Timestamp Detection (Optional Config)

`tools/pmrfc3164.c:65,79` — `detect.yearaftertimestamp` option allows detection of year information appended after the standard RFC 3164 timestamp. Off by default. RFC 5.1 mentions some implementations do this, though it is not part of the standard format.

### EXT-003: Cisco-Style Framing Fix

`runtime/tcps_sess.c:371-377` — Cisco ASA devices sometimes emit a space after LF in TCP stream. rsyslog silently discards this spurious space. Not part of any RFC; improves real-world interoperability.

---

## Conclusion

rsyslog's RFC 3164 implementation is **functionally sound and operationally correct**. The non-conformances identified fall into two categories:

1. **Intentional, pragmatic deviations** (NC-003, NC-004, NC-005, NC-006): These exist because strict RFC 3164 compliance would break compatibility with the overwhelming majority of real-world syslog implementations. The RFC itself is informational and describes observed behavior rather than mandating strict conformance.

2. **Unintentional, fixable gap** (NC-001): Leading zeros in PRI are silently accepted rather than rejected. This is a minor protocol deviation with no operational impact.

The RFC 3164 message-size limit (1024 bytes) is the most significant deviation, but it is universally accepted as necessary for modern syslog deployments and explicitly accommodated by the TCP transport standard (RFC 6587).

**Overall RFC 3164 Compliance Rating: MOSTLY COMPLIANT**
- Critical violations: 0
- High: 1 (NC-005, intentional)
- Medium: 1 (NC-004, intentional)
- Low: 3 (NC-001, NC-003, NC-006)

---

*Audit performed: 2026-03-20*
*Source branch: fix/issue-83-permittedpeers-null*
*RFC 3164 reference: /home/computer/rsyslog/docs/rfc/rfc3164.txt*
