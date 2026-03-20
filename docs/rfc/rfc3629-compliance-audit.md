---
rfc: 3629
title: UTF-8, a transformation format of ISO 10646
module: plugins/mmutf8fix/mmutf8fix.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 3629 Compliance Audit — mmutf8fix.c

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 12
- **Compliant:** 9 | **Partial:** 1 | **Non-Compliant:** 1 | **N/A:** 1

## Scope Note
`plugins/mmutf8fix/mmutf8fix.c` provides two modes: `MODE_CC` (control-character replacement, function `doCC`) and `MODE_UTF8` (full UTF-8 validation, function `doUTF8`). Only `MODE_UTF8` is relevant to RFC 3629. The module *fixes* (replaces invalid sequences with a replacement character) rather than *validates* (accepting or rejecting). Replacement is in-place within the message buffer.

## Clause-by-Clause Analysis

### §3 UTF-8 Definition — Valid Byte Sequences
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | 1-byte sequences: 0x00–0x7F | ✅ | `mmutf8fix.c:268`: `if((c & 0x80) == 0)` — single byte, no action | Compliant |
| MUST | 2-byte sequences: lead byte 0xC2–0xDF, continuation 0x80–0xBF | ⚠️ | `mmutf8fix.c:271`: checks `(c & 0xe0) == 0xc0` — matches 0xC0–0xDF. 0xC0/0xC1 (always overlong) caught by post-hoc overlong check at line 250 (`codepoint < 0x80`). Functionally correct, but 0xC0/0xC1 initially accepted as 2-byte lead bytes. | Functionally correct via overlong check. |
| MUST | 3-byte sequences: complex range (0xE0 0xA0-0xBF / 0xE1-0xEC / 0xED 0x80-0x9F / 0xEE-0xEF) | ⚠️ | `mmutf8fix.c:276`: checks `(c & 0xf0) == 0xe0` — accepts 0xE0–0xEF as 3-byte lead. Sub-ranges (0xE0+0xA0-0xBF, 0xED+0x80-0x9F) enforced via overlong/surrogate post-hoc checks at lines 247-255. | Functionally correct via post-hoc codepoint validation. See NC-001. |
| MUST | 4-byte sequences: 0xF0 0x90-0xBF / 0xF1-0xF3 / 0xF4 0x80-0x8F | ✅ | `mmutf8fix.c:281`: `(c & 0xf8) == 0xf0` — accepts 0xF0–0xF7. Bytes > 0xF4 caught by `codepoint > 0x10FFFF` check at line 258. | Functionally correct. |
| MUST | Bytes 0xC0, 0xC1, 0xF5–0xFF MUST NOT appear | ✅ | 0xC0/0xC1 caught by overlong check; 0xF5–0xFF by `else` branch at line 286 (replacement). | Compliant. |

### §3 Decoding — Invalid Sequence Protection
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Implementations MUST protect against decoding invalid sequences | ✅ | `mmutf8fix.c:207–219` `fixInvldMBSeq` replaces invalid bytes with `pData->replChar` | Compliant |
| MUST NOT | Decoders MUST NOT decode overlong sequences | ✅ | `mmutf8fix.c:247–252`: overlong check: `(2==seqLen && codepoint < 0x80) \|\| (3==seqLen && codepoint < 0x800) \|\| (4==seqLen && codepoint < 0x10000)` | Compliant |
| MUST NOT | Surrogates (U+D800–U+DFFF) MUST NOT be encoded in UTF-8 | ✅ | `mmutf8fix.c:254–255`: `codepoint >= 0xD800 && codepoint <= 0xDFFF` — surrogate codepoints replaced | Compliant |
| MUST | Code points above U+10FFFF MUST be rejected | ✅ | `mmutf8fix.c:257–258`: `codepoint > 0x10FFFF` — over-range codepoints replaced | Compliant |

### §3 — Stray Continuation Bytes
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Stray continuation bytes (0x80–0xBF outside sequence) are invalid | ✅ | `mmutf8fix.c:232–239`: incomplete sequence handling; `mmutf8fix.c:286–290`: stray continuation bytes replaced | Compliant |

### §3 — Truncated Sequences at End of Buffer
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Truncated multi-byte sequences are invalid | ✅ | `mmutf8fix.c:294–298`: after loop, if `bytesLeft > 0` (incomplete sequence at end), `fixInvldMBSeq` called | Compliant |

### MODE_CC — Control Character Mode
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| NOTE | `doCC` replaces any byte with `msg[i] < 32 \|\| msg[i] > 126` | N/A | `mmutf8fix.c:197–204` | Explicitly not a UTF-8 validator. Corrupts valid multi-byte UTF-8 sequences. Documented limitation: "actually breaks some UTF-8 encoding right now." |

## Non-Conformances

### NC-001: 3-byte Lead Byte Range Not Precisely Validated at Byte Level
- **Clause:** §4 ABNF: `UTF8-3 = %xE0 %xA0-BF UTF8-tail / %xE1-EC 2(UTF8-tail) / %xED %x80-9F UTF8-tail / %xEE-EF 2(UTF8-tail)`
- **Requirement:** For 0xE0 lead byte, second byte must be 0xA0–0xBF. For 0xED, second byte must be 0x80–0x9F.
- **Current behavior:** `mmutf8fix.c:276` accepts any continuation byte (0x80–0xBF) for any 3-byte lead. Post-hoc validation detects overlong (0xE0+0x80-0x9F → codepoint < 0x800) and surrogate (0xED+0xA0-0xBF → codepoint in surrogate range). Functionally equivalent outcome.
- **Severity:** LOW — Functionally equivalent; only the checking method differs from the strict byte-range ABNF.
- **Fix:** Add explicit second-byte range checks for 0xE0 and 0xED lead bytes before accumulating the codepoint.

## Conclusion
rsyslog's `mmutf8fix` in `MODE_UTF8` correctly identifies and replaces overlong encodings, surrogate codepoints, out-of-range codepoints, stray continuation bytes, and truncated sequences. The implementation uses post-hoc codepoint validation rather than precise byte-range checks from the RFC 3629 ABNF, but achieves equivalent results. The `MODE_CC` mode corrupts valid UTF-8 (documented) and should not be used on UTF-8 data. The module is a fixer, not a strict validator: it replaces bad bytes rather than rejecting the entire message.
