---
rfc: 822
title: Standard for the Format of ARPA Internet Text Messages
module: plugins/ommail/ommail.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 822 Compliance Audit — ommail

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 18
- **Compliant:** 11 | **Partial:** 4 | **Non-Compliant:** 3 | **N/A:** 0

## Scope Note
RFC 822 specifies the format of message content (headers + body). ommail constructs message headers in `sendSMTP()` (`ommail.c:619–636`). The module generates: `Date:`, `From:`, `To:`, `Subject:`, and `X-Mailer:` headers. RFC 822 was superseded by RFC 2822 in 2001, but the module's source comment explicitly references RFC 821/822.

## Clause-by-Clause Analysis

### §3.1 / §4.1 — Message Structure
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Message = header fields + blank line + body | ✅ | `ommail.c:636` — `Send("\r\n", ...)` sends blank line separating headers from body | Correct |
| MUST | Header fields separated from body by null line (CRLF) | ✅ | Same | |
| MUST | Field syntax: `field-name ":" field-body CRLF` | ✅ | All header sends include field name, `: `, content, `\r\n` | |
| MUST | Field-name must be printable ASCII, no CTLs, no colon | ✅ | All field names are hardcoded ASCII strings | |

### §4.1 — Required Header Fields
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | "Date" field is required | ✅ | `ommail.c:620–621` — `mkSMTPTimestamp()` generates and sends `Date:` header | |
| MUST | Originator ("From") field is required | ✅ | `ommail.c:623–625` — `From: <address>\r\n` sent | |
| MUST | At least one destination field required | ✅ | `ommail.c:627` — `WriteTos()` sends `To:` header | |

### §5 — Date and Time Specification
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Format: `[ day "," ] date time` where date = `1*2DIGIT month 2DIGIT` and time = `hour zone` | ⚠️ | `ommail.c:580–582` — produces e.g. `Fri, 20 Mar 2026 12:34:56 +0000` | 4-digit year is RFC 822 §5.1 **obsolete** form (RFC 822 §5.1 specifies `2DIGIT` year); conforms to RFC 2822 which mandates 4-digit. See NC-822-001. |
| MUST | Day-of-week if present MUST match the date | ✅ | `ommail.c:579–580` — `gmtime_r()` fills `tmCurr`; `szDay[tmCurr.tm_wday]` selects correct day name | |
| MUST | Time zone MUST be expressed | ✅ | `ommail.c:580` — hardcoded `+0000` (UTC) | Correct; uses numeric form |
| SHOULD | Date/time SHOULD express local time | ❌ | `ommail.c:579` — `gmtime_r()` always uses UTC | RFC 822 §5.2 says SHOULD express local time. Using UTC with `+0000` is acceptable; intent is not met. |
| RFC 822 §5.1 | Year MUST be `2DIGIT` (two-digit) | ❌ | `ommail.c:582` — `%4d` (4 digits, e.g., "2026") | **NC-822-001**: Formal violation of RFC 822 §5.1 grammar, correct per RFC 2822. |

### §6 — Address Specification
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | `addr-spec = local-part "@" domain` | ✅ | Addresses passed through from configuration; no validation | Module trusts operator to provide valid addresses |
| SHOULD | `From:` addresses must be machine-usable `addr-spec` | ⚠️ | `ommail.c:623–625` — wraps address in `<>` angle brackets: `From: <address>` | Angle-bracket `route-addr` form is legal per RFC 822 §4.4.1 |
| MUST | `To:` field MUST contain at least one address | ✅ | `ommail.c:242–249` — `WriteTos()` ensures at least one recipient | |
| RFC 822 §6.1 | Multiple recipients in `To:` comma-separated | ✅ | `ommail.c:244–248` — `if(iTos) Send(", ")` correctly separates | |

### §3.1 — Line Length and Folding
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Long header fields SHOULD be folded at ≤72 chars | ❌ | No folding performed on any header | **NC-822-002**: Subject lines from rsyslog templates can be kilobytes long. |
| MUST | Body lines must be US-ASCII text | ⚠️ | `ommail.c:640` — `bodySend()` called with body template; no ASCII validation | **NC-822-003**: rsyslog messages may contain non-ASCII bytes (UTF-8). |

### §4.7 — X-Mailer Field
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| RFC 822 §4.7.5 | User-defined fields MUST have names beginning with "X-" | ✅ | `ommail.c:633` — `"X-Mailer: rsyslog-ommail\r\n"` | Correct naming convention |
| BUG | sizeof used for wrong string | ❌ | `ommail.c:633–634` — `sizeof("x-mailer: rsyslog-ommail\r\n") - 1` with lowercase 'x', but string sent has uppercase 'X' | **NC-822-004**: Coincidentally same length (26 chars). Latent defect. |

## Non-Conformances

### NC-822-001: Four-Digit Year Violates RFC 822 §5.1 Grammar (LOW)
- **Clause:** RFC 822 §5.1 — `date = 1*2DIGIT month 2DIGIT` (2-digit year)
- **Current behavior:** `ommail.c:582` uses `%4d` producing 4-digit year.
- **Severity:** LOW — This is actually correct per RFC 2822 (which supersedes RFC 822 and mandates 4-digit years). No modern MTA will reject a 4-digit year.
- **Fix:** No fix needed in practice. The 4-digit year is the right choice.

### NC-822-002: No Header Line Folding (MEDIUM)
- **Clause:** RFC 822 §3.1.1 / §3.4.8
- **Requirement:** Header fields exceeding ~65-72 characters should be folded by inserting CRLF before whitespace.
- **Current behavior:** `ommail.c:629–631` — `Subject:` sent as single unfolded line. `ommail.c:239–251` — `To:` also unfolded. A long subject (from syslog template) or many recipients can produce headers exceeding 998-character MUST limit (RFC 2822 §2.1.1).
- **Severity:** MEDIUM
- **Fix:** Implement folding in `WriteTos()` and when sending `Subject:` — insert `\r\n ` (CRLF + SP) when line would exceed 78 characters (SHOULD) or 998 characters (MUST).

### NC-822-003: No 7-Bit ASCII Enforcement on Message Body (HIGH)
- **Clause:** RFC 822 §3.1 — "The body is simply a sequence of lines containing ASCII characters"
- **Requirement:** All data must be 7-bit ASCII.
- **Current behavior:** `ommail.c:640` — `bodySend()` passes raw rsyslog message bytes through to SMTP stream. UTF-8 syslog messages (from modern systems) containing bytes >127 are transmitted as-is.
- **Severity:** HIGH — Some SMTP servers reject or corrupt 8-bit data when 8BITMIME is not negotiated. ommail uses HELO (not EHLO), so no SMTP extension negotiation occurs.
- **Fix:** (a) implement quoted-printable/base64 encoding with MIME headers, or (b) strip/replace non-ASCII bytes, or (c) upgrade to EHLO and negotiate 8BITMIME.

### NC-822-004: sizeof() Mismatch for X-Mailer Header (LOW)
- **Clause:** RFC 822 §4.7.5
- **Current behavior:** `ommail.c:633–634` — string `"X-Mailer: rsyslog-ommail\r\n"` sent, but length computed as `sizeof("x-mailer: rsyslog-ommail\r\n") - 1` (lowercase x). Both strings are 26 bytes — coincidentally correct.
- **Severity:** LOW (currently harmless, latent defect)
- **Fix:** Change `sizeof("x-mailer: rsyslog-ommail\r\n")` to `sizeof("X-Mailer: rsyslog-ommail\r\n")`.

## Conclusion
ommail correctly produces minimum required RFC 822 header fields: `Date:`, `From:`, `To:`, `Subject:`. The date format uses 4-digit year (technically a RFC 822 §5.1 deviation, correct per RFC 2822). Structural gaps: no 7-bit ASCII enforcement on message body (potentially transmitting illegal 8-bit content over unextended SMTP), no header line folding (risk of exceeding 998-char MUST limit for long subjects/recipient lists), and latent `sizeof` mismatch.
