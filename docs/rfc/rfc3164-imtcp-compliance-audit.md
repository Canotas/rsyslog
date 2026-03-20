# RFC 3164 — imtcp Compliance Audit Report

**RFC:** [RFC 3164 – The BSD syslog Protocol](https://www.rfc-editor.org/rfc/rfc3164.txt) (C. Lonvick, August 2001)
**Scope:** `plugins/imtcp/imtcp.c` + `runtime/tcps_sess.c` + `runtime/tcpsrv.c` + `tools/pmrfc3164.c`
**Branch:** `feat/rfc3164-imtcp-compliance`
**Issue:** #107
**Date:** 2026-03-20

---

## 1. Architectural Preamble — Transport vs. Format

RFC 3164 conflates **transport** (UDP/514) with **message format** (PRI + HEADER + MSG).
The modern syslog standards cleanly separate these two concerns:

| Layer | Standard | Enforced by |
|-------|----------|-------------|
| UDP transport | RFC 3164 / RFC 5426 | `imudp` module |
| **TCP transport framing** | **RFC 6587** | **`imtcp` + `tcps_sess.c`** |
| TLS transport | RFC 5425 | `imtcp` + stream driver |
| Legacy message format | RFC 3164 (obsoleted) | Parser modules (`pmrfc3164.c`) |
| Current message format | RFC 5424 | Parser modules |

`imtcp` is a **TCP transport module** governed by RFC 6587, not RFC 3164.
After framing, messages are submitted with `NEEDS_PARSING` flag and validated
downstream by the parser chain (`runtime/parser.c` → `tools/pmrfc3164.c`).

**Scope of this audit:**
- §A: RFC 3164 *format requirements* enforced by the parser layer (pmrfc3164.c, parser.c)
- §B: RFC 3164 *transport/size requirements* as applied to TCP context (imtcp, tcps_sess.c)
- §C: RFC 6587 TCP framing compliance (tcps_sess.c)

---

## 2. Normative Requirements Inventory (56 total)

### Legend
| Symbol | Meaning |
|--------|---------|
| ✅ | Compliant |
| ❌ | Non-compliant (deviation documented) |
| ⚠️ | Partially compliant / extended beyond RFC |
| 🔵 | Not applicable to imtcp (relay behavior) |
| 📋 | Implementation note |

---

## 3. Clause-by-Clause Analysis

### 3.1 Section 2 — Transport Layer Protocol

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-001 | Destination port MUST be 514 | ⚠️ | N/A | RFC 3164 = UDP/514. imtcp uses TCP (RFC 6587 allows any port). Configurable via `port` param. |
| R-002 | Source port SHOULD be 514 | 🔵 | N/A | Source port not validated by a receiver; irrelevant to imtcp. |

**Verdict:** Transport deviation is **intentional and standards-compliant** — RFC 6587 governs TCP syslog.

---

### 3.2 Section 4 — Packet Format Overview

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-003 | Payload of UDP/514 packet MUST be treated as valid syslog | ✅ | `tcps_sess.c:260` | imtcp submits all received TCP data as syslog messages via `NEEDS_PARSING`. |
| R-004 | Total packet length MUST NOT exceed 1024 bytes | ❌ | `glbl.c:212` | **Default buffer = 8192 bytes**. See §4.1 below. |
| R-005 | Empty packets SHOULD NOT be transmitted | 📋 | N/A | Not enforced by receiver (RFC says "SHOULD NOT transmit", not "MUST NOT receive"). |

---

### 3.3 Section 4.1.1 — PRI Part

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-006 | PRI MUST have 3, 4, or 5 characters (1–3 digits + `<` + `>`) | ✅ | `parser.c:554-583` | PRI parsing accepts 1–3 digits between `<` and `>`. |
| R-007 | Code set MUST be 7-bit ASCII in 8-bit field | ✅ | `parser.c:554` | `isdigit()` limits PRI to ASCII digits. |
| R-008 | Priority = (Facility × 8) + Severity | ✅ | `rsyslog.h:197` | `LOG_MAXPRI = 191` enforced; values > 191 set to `LOG_PRI_INVLD`. |
| R-009 | Leading zeros MUST NOT be used (except `<0>`) | ❌ | `parser.c:554-583` | Parser does **not** reject `<007>` or `<034>` — leading zeros are silently accepted. |
| R-010 | Facility range 0–23, Severity range 0–7 | ✅ | `rsyslog.h:197` | Enforced via `LOG_MAXPRI = 191`. |

**Non-conformance NC-001:** Leading zeros in PRI are not rejected.
- **RFC 3164 §4.1.1:** "The only time a value of '0' will follow the '<' is for the Priority value of '0'. Otherwise, leading '0's MUST NOT be used."
- **Current behavior:** `<007>` is parsed as priority 7, silently ignoring the leading zeros.
- **Severity:** Low — affects strict compliance but not operational correctness.

---

### 3.4 Section 4.1.2 — HEADER Part (TIMESTAMP + HOSTNAME)

#### TIMESTAMP

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-011 | TIMESTAMP format: `Mmm dd hh:mm:ss` | ✅ | `pmrfc3164.c:215-236` | `ParseTIMESTAMP3164()` in `datetime.c` handles the exact RFC 3164 format. |
| R-012 | Month: English 3-letter abbreviation | ✅ | `datetime.c` | Jan, Feb, Mar … Dec parsed via locale-independent table. |
| R-013 | Day < 10: space-padded (`Aug  7`) | ✅ | `datetime.c` | Space-padding accepted and parsed correctly. |
| R-014 | Time: 24-hour format `hh:mm:ss` | ✅ | `datetime.c` | Range 00–23:00–59:00–59 parsed. |
| R-015 | TIMESTAMP SHOULD be local time of device | 📋 | `pmrfc3164.c:220` | Optional default TZ applied if not in message. |
| R-016 | Single space MUST follow TIMESTAMP | ✅ | `pmrfc3164.c:236` | Space terminator consumed after timestamp parse. |
| R-017 | Year MUST NOT be in TIMESTAMP field | ⚠️ | `pmrfc3164.c:218` | `bDetectYearAfterTimestamp` option allows year detection. **Off by default.** |

**Note NC-002 (Minor):** Optional `detect-year-after-timestamp` config allows ingesting non-RFC-3164 timestamps with year. This is a configurable extension, disabled by default — operationally benign.

#### HOSTNAME

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-018 | HOSTNAME MUST NOT contain embedded spaces | ✅ | `pmrfc3164.c:279-314` | Space terminates HOSTNAME parsing loop. |
| R-019 | Domain name MUST NOT be included | ❌ | `pmrfc3164.c:279` | rsyslog accepts FQDN (dots allowed). See NC-003. |
| R-020 | IPv4 in dotted-decimal notation | ✅ | `pmrfc3164.c:279` | Dots permitted in HOSTNAME field. |
| R-021 | IPv6 per RFC 2373 | ✅ | `pmrfc3164.c:279` | Square brackets optionally allowed via `permit.squarebracketsinhostname`. |
| R-022 | Single space MUST follow HOSTNAME | ✅ | `pmrfc3164.c:314` | Space consumed after HOSTNAME. |
| R-023 | HOSTNAME SHOULD be hostname or IP | ✅ | `pmrfc3164.c:279-314` | Parsed correctly from message. |

**Non-conformance NC-003:** Domain names in HOSTNAME field are **not rejected**.
- **RFC 3164 §4.1.2:** "The Domain Name MUST NOT be included in the HOSTNAME field."
- **Current behavior:** `pmrfc3164.c:279` allows `.` in HOSTNAME, accepting FQDNs like `host.example.com`.
- **Real-world rationale:** Most real-world syslog senders include FQDNs. Strict enforcement would break virtually all production deployments.
- **Severity:** Low — intentional pragmatic deviation.

**Extension EXT-001:** Additional characters in HOSTNAME are allowed via config options:
- `permit.atsignsinhostname` → allows `@`
- `permit.slashesinhostname` → allows `/`
- `permit.squarebracketsinhostname` → allows `[` `]`
- **RFC says:** alphanumeric only (STD 13 hostname). These are opt-in extensions.

---

### 3.5 Section 4.1.3 — MSG Part (TAG + CONTENT)

#### TAG

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-024 | TAG MUST NOT exceed 32 characters | ❌ | `rsyslog.h:195` | `CONF_TAG_MAXSIZE = 512`. **32-char limit removed.** See NC-004. |
| R-025 | TAG: ABNF alphanumeric characters only | ⚠️ | `pmrfc3164.c:341-361` | Any character except `:` and space accepted in TAG. |
| R-026 | Non-alphanumeric character terminates TAG | ✅ | `pmrfc3164.c:341-361` | `:` or space terminates TAG parsing. |

**Non-conformance NC-004 (Critical from RFC standpoint):** TAG 32-character limit not enforced.
- **RFC 3164 §4.1.3:** "The TAG is a string of ABNF alphanumeric characters that MUST NOT exceed 32 characters."
- **Current behavior:** rsyslog accepts TAG up to 512 characters.
- **Code comment** (`pmrfc3164.c:335-339`): *"Starting 2008-04-04, we have removed the 32 character size limit from RFC3164. This had bad effects on existing environments, as sysklogd didn't obey it either."*
- **Impact:** Real-world programs generate tags > 32 chars. Enforcement would break interoperability with common senders (Apache, systemd journal, etc.).
- **Severity:** Medium from RFC perspective; intentional and widely-accepted deviation.

#### CONTENT

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-027 | MSG MUST contain visible printing characters | ⚠️ | `pmrfc3164.c:376-383` | No character-level validation of MSG content performed. |
| R-028 | Code set: 7-bit ASCII in 8-bit field (traditional) | ⚠️ | N/A | No encoding validation. UTF-8 and arbitrary bytes pass through. |
| R-029 | Other code sets MAY be used (visible chars + spaces) | ✅ | N/A | Accepted by design. |

---

### 3.6 Section 4.2 — Message Size Limit

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-030 | Total packet MUST NOT exceed 1024 bytes | ❌ | `glbl.c:212` | Default `maxmessagesize = 8192`. See NC-005. |
| R-031 | Receiver MUST NOT malfunction on >1024 byte messages | ✅ | `tcps_sess.c:479-496` | Oversized messages are truncated or split, not crash. |
| R-032 | Device MUST NOT retransmit >1024 byte messages | 🔵 | N/A | Sender behavior; not enforceable by receiver. |

**Non-conformance NC-005:** 1024-byte message size limit not enforced.
- **RFC 3164 §4.1:** "The total length of the packet MUST be 1024 bytes or less."
- **RFC 3164 §6.1:** "The message length MUST NOT exceed 1024 bytes."
- **Current behavior:** imtcp default buffer = **8192 bytes**; configurable to **2 GB** (`maxmessagesize`).
- **Rationale:** RFC 6587 §3.4 allows larger messages over TCP. Modern syslog deployments routinely exceed 1024 bytes (structured data, JSON payloads, audit logs).
- **Security note §6.1:** "Older syslog versions experienced problems receiving messages exceeding 1024 bytes" → imtcp correctly handles oversized messages without malfunction.
- **Severity:** High from strict RFC 3164 standpoint; **intentional and necessary** for modern TCP syslog.

---

### 3.7 Section 4.3 — Relay Behavior

All relay requirements (R-033 through R-036) apply to **relay** devices, not collectors.
`imtcp` acts as a **collector** — it is the final destination. Relay behavior is not implemented
in imtcp and is **not applicable**.

| ID | Requirement | Status | Notes |
|----|-------------|--------|-------|
| R-033 | Relay MUST forward packets without modification | 🔵 | imtcp is a collector, not a relay. |
| R-034 | Relay MUST add TIMESTAMP if missing | 🔵 | Not applicable. |
| R-035 | Relay MUST insert PRI=13 if PRI missing | 🔵 | Not applicable. |
| R-036 | Relay MUST truncate to 1024 bytes after expansion | 🔵 | Not applicable. |

---

### 3.8 Section 6 — Security Considerations

| ID | Requirement | Status | Location | Notes |
|----|-------------|--------|----------|-------|
| R-037 | Receivers MUST NOT malfunction on >1024 byte messages | ✅ | `tcps_sess.c:479-496` | Truncation logic prevents crash. |
| R-038 | Collectors MUST NOT malfunction if message lacks `<>` around PRI | ✅ | `parser.c:554-583` | Missing/invalid PRI falls back to `LOG_PRI_INVLD`. |
| R-039 | Devices MUST NOT malfunction receiving non-specified characters | ✅ | `tcps_sess.c` | No character filtering that could crash the daemon. |

---

### 3.9 Section 5 — RFC 6587 TCP Framing (imtcp-specific)

| Feature | RFC 6587 Requirement | Status | Location |
|---------|---------------------|--------|----------|
| Octet-counting framing | MUST support | ✅ | `tcps_sess.c:366-498` |
| Non-transparent (LF) framing | MUST support | ✅ | `tcps_sess.c:378-449` |
| Auto-detection (digit → octet-count, `<` → LF) | Described | ✅ | `tcps_sess.c:366-381` |
| Additional frame delimiter | Extension | ✅ | `addtlframedelimiter` param |
| Cisco ASA SP workaround | Extension | ✅ | `framingfix.cisco.asa` param |
| Max octet-count value | Implementation-defined | ✅ | 200,000,000 bytes (configurable) |
| Disable LF delimiter | Extension | ✅ | `disablelfdelimiter` param |

**RFC 6587 compliance: ✅ FULLY COMPLIANT**

---

## 4. Non-Conformance Summary

| ID | RFC Section | Severity | Description | Intentional | Impact |
|----|-------------|----------|-------------|-------------|--------|
| **NC-001** | §4.1.1 | Low | Leading zeros in PRI not rejected (`<007>` accepted) | No | Strict protocol violation; no operational impact |
| **NC-002** | §4.1.2 | Informational | Year-after-timestamp extension (opt-in) | Yes | Extension; off by default |
| **NC-003** | §4.1.2 | Low | FQDN (dots) allowed in HOSTNAME field | Yes | Breaking change if enforced |
| **NC-004** | §4.1.3 | Medium | TAG 32-char limit removed (allows up to 512) | Yes | Documented; breaks RFC but improves real-world compat |
| **NC-005** | §4.1 / §6.1 | High | 1024-byte message limit not enforced (default 8192) | Yes | Required for modern deployments |
| **EXT-001** | §4.1.2 | Informational | Additional HOSTNAME chars (`@`, `/`, `[]`) via config | Yes | Opt-in extensions |

---

## 5. Compliance Matrix Summary

```
RFC 3164 Compliance by Category (imtcp + parser layer)
═══════════════════════════════════════════════════════

Category              Status    Details
─────────────────────────────────────────────────────────
Transport (UDP/514)   ⚠️  EXT   TCP via RFC 6587 — correct layered architecture
TCP Framing           ✅  FULL  RFC 6587 fully implemented (both framing modes)
PRI Parsing           ✅  FULL  0–191 range enforced; leading-zero MUST NOT not rejected
PRI leading zeros     ❌  NC    Leading zeros silently accepted (NC-001)
TIMESTAMP format      ✅  FULL  Mmm dd hh:mm:ss correctly parsed
TIMESTAMP year ext.   ⚠️  EXT   Optional extension, off by default (NC-002)
HOSTNAME spaces       ✅  FULL  Embedded spaces correctly rejected
HOSTNAME domain       ❌  NC    FQDN dots accepted (NC-003) — pragmatic deviation
HOSTNAME extra chars  ⚠️  EXT   @ / [] opt-in via config (EXT-001)
TAG 32-char limit     ❌  NC    Limit raised to 512 chars (NC-004) — documented
TAG termination       ✅  FULL  Non-alphanumeric char terminates TAG
MSG character set     ⚠️  EXT   No 7-bit ASCII enforcement; UTF-8 passthrough
Size ≤ 1024 bytes     ❌  NC    Default 8192, configurable to 2GB (NC-005) — intentional
Oversized no-crash    ✅  FULL  Truncation/split logic, no daemon crash
Missing PRI no-crash  ✅  FULL  Falls back gracefully
Relay behavior        🔵  N/A   imtcp is a collector, not a relay
```

---

## 6. Recommendations

### 6.1 Should Fix (low effort, improves strict compliance)

**NC-001 — Reject leading zeros in PRI**
- **File:** `runtime/parser.c` ~line 554
- **Fix:** After parsing the PRI integer, check if original string had leading zeros
  (i.e., length of digit string > 1 and first digit is `'0'`). Log a warning and
  optionally reject/mark as invalid.
- **Risk:** Very low — leading zeros are ambiguous but harmless.

### 6.2 Document Only (intentional deviations, should not be changed)

**NC-004 — TAG 32-char limit**
- Enforce via optional config flag `strict.rfc3164.tag.maxsize` (default off)
- Enables strict environments to opt in without breaking others.

**NC-005 — 1024-byte limit**
- Already configurable. Add a `strict.rfc3164.maxmessagesize` config that enforces 1024 bytes.
- Reject (with log) messages exceeding 1024 bytes if enabled.

**NC-003 — FQDN in HOSTNAME**
- Document as intentional deviation. RFC 5424 (the successor) explicitly allows FQDN.

### 6.3 Verify Further

- **Character-level validation of MSG** (R-027): Consider a sanitize mode that replaces
  non-printable, non-space characters with `?` or escapes them. RFC §6.6 notes
  confidentiality risks from arbitrary content.

---

## 7. Files and Line References

| Component | File | Key Lines |
|-----------|------|-----------|
| TCP framing state machine | `runtime/tcps_sess.c` | 354–503 |
| Octet-counting detection | `runtime/tcps_sess.c` | 366–381 |
| Oversized msg handling | `runtime/tcps_sess.c` | 479–496 |
| PRI parsing + validation | `runtime/parser.c` | 554–583 |
| Max PRI constant | `runtime/rsyslog.h` | 197 |
| RFC 3164 message parser | `tools/pmrfc3164.c` | 176–383 |
| TIMESTAMP parsing | `tools/pmrfc3164.c` | 215–236 |
| HOSTNAME parsing | `tools/pmrfc3164.c` | 268–326 |
| TAG parsing + 32-char note | `tools/pmrfc3164.c` | 328–367 |
| TAG max size constant | `runtime/rsyslog.h` | 195 |
| HOSTNAME max size constant | `runtime/rsyslog.h` | 196 |
| Global max message size | `runtime/glbl.c` | 212 |
| imtcp config params | `plugins/imtcp/imtcp.c` | 197–280 |
| RFC 3164 document | `docs/rfc/rfc3164.txt` | — |

---

## 8. Conclusion

`imtcp` is **architecturally correct**: it is a TCP transport module (RFC 6587) and
correctly delegates message format parsing to the parser chain (RFC 3164 / RFC 5424).

**RFC 6587 (TCP framing): FULLY COMPLIANT ✅**

**RFC 3164 (message format, via parser layer):**
- 5 non-conformances identified
- 3 are **intentional, pragmatic deviations** required for real-world interoperability
  (NC-003 FQDN, NC-004 TAG length, NC-005 message size)
- 1 is **unintentional** and fixable with low risk: NC-001 (leading zeros in PRI)
- 1 is an **opt-in extension**: NC-002 (year in timestamp)

The most significant RFC 3164 deviation — the 1024-byte message size limit — is a
well-known, accepted departure from the original spec, necessary for all modern
TCP syslog deployments and explicitly accommodated by RFC 6587.

---

*Report generated from analysis of rsyslog source code (branch `feat/rfc3164-imtcp-compliance`, issue #107)*
*RFC 3164 reference: `docs/rfc/rfc3164.txt`*
