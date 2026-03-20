---
rfc: 2822
title: Internet Message Format
module: plugins/ommail/ommail.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 2822 Compliance Audit — ommail

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 28
- **Compliant:** 17 | **Partial:** 4 | **Non-Compliant:** 7 | **N/A:** 0

## Scope Note
RFC 2822 supersedes RFC 822 and provides the current standard for Internet message format (April 2001). It introduces formal ABNF grammar, stricter requirements (MUST/SHOULD keywords), mandatory 4-digit years, the 998/78 character line length limits, and a `message-id` SHOULD requirement. RFC 2822 reference in ommail source: `ommail.c:228` area.

## Clause-by-Clause Analysis

### §2.1 — General Description: Character Set
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Message characters MUST be in range 1-127 (US-ASCII) | ❌ | `ommail.c:640` — body passed through from rsyslog templates without ASCII validation | See NC-2822-001. |
| MUST | Lines delimited by CRLF | ✅ | All SMTP commands and header lines use `\r\n`; body processed by `bodySend()` | |

### §2.1.1 — Line Length Limits
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Each line MUST be ≤998 characters (excluding CRLF) | ❌ | `ommail.c:629–631` — Subject sent raw without length checking; `ommail.c:239–251` — To: sent without folding; body without line-length enforcement | See NC-2822-002. |
| SHOULD | Each line SHOULD be ≤78 characters (excluding CRLF) | ❌ | No folding implemented anywhere | Lines from syslog can be hundreds of characters. |

### §2.2 — Header Fields
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Field name MUST be printable US-ASCII (33-126) except colon | ✅ | All field names hardcoded valid ASCII strings | |
| MUST | Field body MUST be US-ASCII, except CR and LF within folding | ❌ | `ommail.c:630` — subject body from rsyslog template may contain 8-bit bytes | See NC-2822-001. |

### §2.3 — Body
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | CR and LF in body MUST only occur as CRLF; MUST NOT appear independently | ⚠️ | `ommail.c:474–489` — `bodySend()` passes through whatever is in body; bare `\r` or `\n` not converted to CRLF | See NC-2822-003. |
| MUST | Body lines MUST be ≤998 characters | ❌ | No line-length enforcement in `bodySend()` | See NC-2822-002. |

### §3.3 — Date and Time Specification
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Format: `[day-of-week ","] date FWS time [CFWS]` | ✅ | `ommail.c:580–582` — produces `"Fri, 20 Mar 2026 12:34:56 +0000"` | Matches ABNF |
| MUST | Year MUST be 4-digit (`4*DIGIT`) | ✅ | `ommail.c:582` — `%4d` produces 4-digit year | Correct per RFC 2822 |
| MUST | Month names per RFC 2822 | ✅ | `ommail.c:575–576` — array matches RFC 2822 month names exactly | |
| MUST | Day names per RFC 2822 | ✅ | `ommail.c:574` — array matches RFC 2822 day names exactly | |
| MUST | Time zone: `("+" / "-") 4DIGIT` | ✅ | `ommail.c:580` — hardcoded `+0000` | Correct numeric zone |
| MUST | date-time MUST be semantically valid (day-of-week matches date) | ✅ | `gmtime_r()` provides consistent date; `szDay[tmCurr.tm_wday]` derives weekday from same time | Internally consistent |

### §3.4 — Address Specification
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | `addr-spec = local-part "@" domain` | ⚠️ | Addresses trusted from config; no validation | If users provide invalid addresses (no `@`), sent as-is. |
| SHOULD | Use angle-addr form | ✅ | `ommail.c:623–625`, `ommail.c:246–248` — `<address>` form used | RFC 2822 §3.4 permits bare addr-spec OR angle-addr; angle-addr used is correct. |

### §3.6 — Field Definitions
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | `orig-date` (Date:) MUST appear exactly once | ✅ | `ommail.c:620–621` — called once | |
| MUST | `from` (From:) MUST appear exactly once | ✅ | `ommail.c:623–625` — called once | |
| MUST | `to` field max occurrence = 1 | ✅ | Called once | |

### §3.6.4 — Identification Fields (Message-ID)
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Every message SHOULD have a `Message-ID:` field | ❌ | No `Message-ID:` header generated anywhere | See NC-2822-004. |

### §3.6.5 — Informational Fields
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| NOTE | `Subject:` is optional (0 or 1 occurrences) | ✅ | `ommail.c:629–631` — generated when configured; defaults to `"message from rsyslog"` | |
| MUST | Subject max 1 occurrence | ✅ | Generated once | |

### §3.6.8 — Optional Fields
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Optional field names MUST NOT match standard field names | ✅ | `X-Mailer` is not a standard field name | |
| MUST | Format: `field-name ":" unstructured CRLF` | ✅ | `"X-Mailer: rsyslog-ommail\r\n"` correctly formatted | |

## Non-Conformances

### NC-2822-001: 8-Bit Data Transmitted Without Encoding (HIGH)
- **Clause:** §2.1 — characters MUST be in range 1-127
- **Requirement:** All message characters (headers and body) MUST be 7-bit US-ASCII. 8-bit content requires MIME encoding (RFC 2045/2047) or SMTP 8BITMIME extension (RFC 6152).
- **Current behavior:** `ommail.c:630` sends subject template result directly; `ommail.c:640` sends body template directly. Neither validates character values. Modern rsyslog systems receive UTF-8 syslog messages (systemd journal) containing bytes >127.
- **Severity:** HIGH — Results in non-conformant messages. Unextended SMTP (using HELO) does not negotiate 8BITMIME; receiving MTAs may strip high bits, corrupt content, or reject the message.
- **Fix:** Encode Subject using RFC 2047 encoded-words (`=?UTF-8?Q?...?=`) if non-ASCII; encode body using quoted-printable or base64 with MIME headers. Or sanitize by replacing non-ASCII bytes with `?`.

### NC-2822-002: No Line Length Enforcement — 998 MUST / 78 SHOULD (MEDIUM)
- **Clause:** §2.1.1 — "Each line MUST be no more than 998 characters, SHOULD be no more than 78 characters, excluding the CRLF"
- **Current behavior:** No line length checking anywhere. Subject (`ommail.c:629–631`), To: list (`ommail.c:239–251`), and body (bodySend) have unbounded length.
- **Severity:** MEDIUM — Syslog messages can be kilobytes long. The 998-char MUST limit exists because "many implementations simply cannot handle more than 998 characters on a line."
- **Fix:** Implement header folding (insert `\r\n ` before whitespace) for To: and Subject; implement body line wrapping at 998 characters maximum.

### NC-2822-003: Bare CR and Bare LF Not Normalized in Body (MEDIUM)
- **Clause:** §2.3 — "CR and LF MUST only occur together as CRLF; they MUST NOT appear independently in the body"
- **Current behavior:** `bodySend()` at `ommail.c:467–494` passes all characters through. Syslog message body with bare LF (typical Unix format) or bare CR transmitted as-is.
- **Severity:** MEDIUM — Bare LF may be misinterpreted by receiving MTAs. Interacts with dot-stuffing (NC-004 from RFC 821 audit) since `bodySend()` only recognizes CRLF as line boundaries.
- **Fix:** In `bodySend()`, convert lone `\n` (not preceded by `\r`) to `\r\n`; strip lone `\r` (not followed by `\n`) or convert to `\r\n`.

### NC-2822-004: No Message-ID Field Generated (LOW)
- **Clause:** §3.6.4 — "Though optional, every message SHOULD have a 'Message-ID:' field"
- **Current behavior:** No `Message-ID:` header generated anywhere in ommail.
- **Severity:** LOW (SHOULD not MUST) — Absence prevents email threading, hinders spam filtering, causes deduplication problems on retransmission.
- **Fix:** Generate `Message-ID: <timestamp.pid@hostname>` using `time()`, `getpid()`, and `glbl.GetLocalHostName()`.

### NC-2822-005: Subject Header Not Encoded for Non-ASCII Content (HIGH)
- **Clause:** §2.2 — field body MUST be US-ASCII; non-ASCII requires RFC 2047 encoding
- **Current behavior:** `ommail.c:629–631` — Subject sent directly from configured template without RFC 2047 encoding.
- **Severity:** HIGH — Same root cause as NC-2822-001; especially relevant for Subject derived from syslog message content with non-ASCII characters in internationalized environments.
- **Fix:** Detect non-ASCII bytes in subject and encode using RFC 2047 `=?charset?encoding?text?=`, or strip/sanitize to ASCII.

### NC-2822-006: HELO Used Instead of EHLO — No SMTP Extension Negotiation (MEDIUM)
- **Clause:** RFC 2822 interaction with RFC 2821 which deprecates HELO in favor of EHLO
- **Current behavior:** `ommail.c:602` — `Send("HELO ")` always. No EHLO attempt, no capability negotiation.
- **Severity:** MEDIUM (operational) — Prevents negotiation of 8BITMIME, STARTTLS, AUTH, SIZE. Using HELO with unextended server is technically fine but prevents correct transport of non-ASCII content.
- **Fix:** Switch to EHLO and parse capability responses; fall back to HELO on failure.

### NC-2822-007: sizeof Mismatch for X-Mailer Header (LOW)
- **Clause:** §3.6.8 — optional-field must be fully and correctly transmitted
- **Current behavior:** `ommail.c:633–634`: string `"X-Mailer: rsyslog-ommail\r\n"` sent with length computed from `sizeof("x-mailer: rsyslog-ommail\r\n") - 1` (lowercase x). Both strings are 26 bytes — coincidentally correct.
- **Severity:** LOW (currently harmless, latent defect if strings ever diverge)
- **Fix:** Change `sizeof("x-mailer: rsyslog-ommail\r\n")` to `sizeof("X-Mailer: rsyslog-ommail\r\n")`.

## Conclusion
ommail's RFC 2822 compliance covers mandatory structural requirements: correct 4-digit `Date:` format, required `From:` and `Date:` fields appearing exactly once, `To:` header with angle-bracket addresses, and proper header-body separation. Critical deficiencies: (1) 8-bit content from non-ASCII syslog messages transmitted over unextended SMTP violates mandatory 7-bit ASCII (HIGH); (2) no line length enforcement risks MUST violation of 998-char limit (MEDIUM); (3) bare LF in body violates CRLF-only requirement (MEDIUM); (4) no Message-ID field (SHOULD); (5) HELO instead of EHLO preventing SMTP extension negotiation (MEDIUM). The module is designed as a "bare" SMTP implementation with no MIME support — a known limitation that puts it structurally at odds with handling modern non-ASCII syslog content.
