---
rfc: 821
title: Simple Mail Transfer Protocol
module: plugins/ommail/ommail.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 821 Compliance Audit — ommail

## Summary
- **Status:** MOSTLY COMPLIANT (with notable non-conformances)
- **Total clauses checked:** 22
- **Compliant:** 14 | **Partial:** 4 | **Non-Compliant:** 4 | **N/A:** 0

## Scope Note
ommail acts as a **sender-SMTP** (client) only. It opens a TCP connection to a configured mail server and drives the SMTP envelope transaction. Receiver-SMTP roles, relay logic, VRFY/EXPN, RSET, TURN, NOOP are out of scope for a minimal sending implementation.

## Clause-by-Clause Analysis

### §2 / §3.5 — Connection Establishment and 220 Greeting
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Sender MUST wait for 220 "Service ready" reply before sending commands | ✅ | `ommail.c:600` — `readResponse(pWrkrData, &iState, 220)` called immediately after `serverConnect()` | Correctly waits for greeting |

### §3.5 / §4.1.1 — HELO Command
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | First command MUST be HELO | ✅ | `ommail.c:602–606` — `Send("HELO ")` sent before MAIL FROM | Correct sequencing |
| MUST | HELO argument MUST be domain/hostname of sender | ⚠️ | `ommail.c:603–604` — uses `glbl.GetLocalHostName()` | Uses system hostname; may not be FQDN. Acceptable in practice. |
| MUST | Expect 250 reply to HELO | ✅ | `ommail.c:606` — `readResponse(pWrkrData, &iState, 250)` | Correctly validated |

### §3.1 / §4.1.1 — MAIL Command
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Syntax: `MAIL SP FROM:<reverse-path> CRLF` | ✅ | `ommail.c:608–611` — `"MAIL FROM:<"` + address + `">\r\n"` | Correct syntax |
| MUST | Expect 250 OK reply | ✅ | `ommail.c:611` — `readResponse(..., 250)` | |
| SHOULD | Handle 4xx/5xx error responses appropriately | ❌ | `ommail.c:556–558` — all errors collapse to `RS_RET_SMTP_ERROR` | See NC-001: no temp/perm error distinction |

### §3.1 / §4.1.1 — RCPT Command
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Syntax: `RCPT SP TO:<forward-path> CRLF` | ✅ | `ommail.c:215–218` — `"RCPT TO:<"` + address + `">\r\n"` | Correct syntax |
| MUST | Expect 250 reply (or 251 for forwarding) | ⚠️ | `ommail.c:613` — `WriteRcpts(..., 250)` only | 251 (User not local; will forward) treated as error. See NC-002. |
| MUST | Handle rejection of one recipient without aborting others | ❌ | `ommail.c:613` — `WriteRcpts` aborts entire transaction on any non-250 reply | See NC-003. |

### §3.1 / §4.1.1 — DATA Command
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Syntax: `DATA CRLF` | ✅ | `ommail.c:615` — `Send("DATA\r\n", ...)` | |
| MUST | Wait for 354 intermediate reply before sending data | ✅ | `ommail.c:616` — `readResponse(..., 354)` | |
| MUST | End of mail data indicated by `<CRLF>.<CRLF>` | ✅ | `ommail.c:643` — `Send("\r\n.\r\n", ...)` | Correct termination sequence |
| MUST | Expect 250 OK after end-of-data | ✅ | `ommail.c:644` — `readResponse(..., 250)` | |

### §4.5.2 — Transparency (Dot-Stuffing)
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Lines starting with '.' in DATA MUST have an additional '.' prepended | ⚠️ | `ommail.c:454–499` — `bodySend()` implements dot-stuffing | Dot-stuffing only triggered after `\r\n` (CRLF). Bare `\n` (LF-only) does NOT set `bInStartOfLine`. See NC-004. |
| MUST | Dot-stuffing applies to all DATA phase data | ⚠️ | `ommail.c:619–636` — header lines sent via raw `Send()`, not `bodySend()` | Headers are part of DATA phase; a header starting with '.' after CRLF would not be stuffed (unusual but structurally incorrect). |

### §4.1.1 — QUIT Command
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Last command MUST be QUIT | ✅ | `ommail.c:646–647` — `Send("QUIT\r\n")` | |
| MUST | Sender should not close until QUIT reply received | ✅ | `ommail.c:647` — `readResponse(..., 221)` before `serverDisconnect()` | Correct |

### §4.2 — Reply Code Handling
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Multi-line reply: `ddd-text` = continuation; `ddd SP text` = final | ✅ | `ommail.c:547–559` — loops while `buf[3] == '-'` | Correct multi-line handling |
| MUST | 2xx = success, 4xx = temp failure, 5xx = perm failure | ❌ | `ommail.c:536–563` — readResponse only accepts one expected code | See NC-001. |
| MUST | 421 may be received at any time; treat as temp error | ❌ | Not handled separately | Treated as SMTP error indistinguishably from 5xx. |

### §4.3 — Command Sequencing
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Commands in order: HELO → MAIL → RCPT(s) → DATA → data → QUIT | ✅ | `ommail.c:599–650` — `sendSMTP()` follows prescribed sequence | |

## Non-Conformances

### NC-001: No Distinction Between Temporary and Permanent SMTP Errors (MEDIUM)
- **Clause:** §4.2, §4.3
- **Requirement:** 4xx = temp/retryable failure; 5xx = permanent failure. RFC 821 Example 1 shows 550 for one RCPT while session continues.
- **Current behavior:** `readResponse()` compares full three-digit code against a single expected value. Any mismatch → `RS_RET_SMTP_ERROR`. Caller returns `RS_RET_SUSPENDED` regardless of 421/452 (temp) vs 550/554 (permanent). rsyslog retries messages unconditionally.
- **Severity:** MEDIUM — Retry storms on permanent failures (e.g., 550 "No Such User").
- **Fix:** Check first digit of reply code; treat 4xx as `RS_RET_SUSPENDED` and 5xx as permanent failure.

### NC-002: RCPT 251 Reply Treated as Error (MEDIUM)
- **Clause:** §3.1, §4.2, §4.3
- **Requirement:** RFC 821 §4.3: RCPT success codes are 250 AND 251. Reply 251 ("User not local; will forward") is a success.
- **Current behavior:** `WriteRcpts()` calls `readResponse(..., 250)`. A 251 reply causes `RS_RET_SMTP_ERROR` and aborts the transaction.
- **Severity:** MEDIUM — Mail to forwarded recipients will silently fail.
- **Fix:** Accept both 250 and 251 as success for RCPT TO.

### NC-003: Single RCPT Rejection Aborts Entire Transaction (HIGH)
- **Clause:** §3.1 — "If the recipient is unknown the receiver-SMTP returns a 550 Failure reply. This second step of the procedure can be repeated any number of times."
- **Requirement:** A RCPT rejection applies only to that recipient. RFC 821 Example 1 explicitly shows 550 for one recipient while others succeed.
- **Current behavior:** `WriteRcpts()` uses `CHKiRet(readResponse(...))` which `ABORT_FINALIZE`s the entire `sendSMTP()` on the first RCPT failure, discarding all subsequent recipients.
- **Severity:** HIGH — When sending to multiple recipients and one is invalid, no recipient receives the message.
- **Fix:** Continue the RCPT loop even on per-recipient failures; track which recipients succeeded; only abort if no recipient was accepted before DATA.

### NC-004: Dot-Stuffing Does Not Handle Bare-LF Line Endings (LOW)
- **Clause:** §4.5.2
- **Requirement:** Applies to ALL lines in the DATA phase, including lines separated by bare LF.
- **Current behavior:** `bodySend()` at `ommail.c:478–479` sets `bInStartOfLine = 1` only when `bHadCR == 1` (i.e., only after `\r\n`). A lone `\n` without preceding `\r` does not set the flag. Body content with Unix line endings (bare LF) will not have leading '.' escaped.
- **Severity:** LOW — Syslog log messages rarely begin with '.'.
- **Fix:** Set `bInStartOfLine = 1` on any `\n`, regardless of whether preceded by `\r`.

## Conclusion
ommail implements the correct RFC 821 command sequence (HELO → MAIL FROM → RCPT TO → DATA → content → QUIT) using CRLF line endings, proper 220/250/354/221 response validation, and multi-line reply parsing. Critical structural deficiencies: (1) single RCPT failure aborts entire transaction — a serious bug for multi-recipient mail (HIGH); (2) RCPT 251 treated as failure (MEDIUM); (3) no temp/perm error distinction causing potential retry storms (MEDIUM); (4) dot-stuffing misses bare-LF line endings (LOW).
