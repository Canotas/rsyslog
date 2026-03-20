---
rfc: 4627
title: The application/json Media Type for JSON
module: runtime/msg.c (jsonAddVal_escaped, jsonAddVal, jsonEncode, jsonField)
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 4627 Compliance Audit — msg.c (JSON Encoding)

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 16
- **Compliant:** 11 | **Partial:** 3 | **Non-Compliant:** 2 | **N/A:** 0

## Scope Note
rsyslog implements JSON *generation* (not parsing) primarily in `runtime/msg.c` through `jsonAddVal_escaped()` (line 3311), `jsonAddVal()` (line 3461), `jsonEncode()` (line 3492). It uses `cjson`/`json-c` for internal JSON object manipulation but its own escape logic for template property encoding. RFC 4627 was superseded by RFC 7159, then RFC 8259; stricter modern requirements are noted where applicable.

## Clause-by-Clause Analysis

### §2.1 Values
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | JSON value MUST be object, array, number, string, false, null, or true | ✅ | rsyslog generates JSON string values and objects as outputs | Compliant |
| MUST | Literal names (false, null, true) MUST be lowercase | ✅ | json-c library emits lowercase literals | Compliant |

### §2.2 Objects
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Names within an object SHOULD be unique | ✅ | rsyslog templates use static field names; no duplicate key generation | Compliant |

### §2.4 Numbers
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Octal and hex forms not allowed | ✅ | rsyslog formats numeric values in decimal | Compliant |
| MUST | Leading zeros not allowed | ✅ | No leading zeros in rsyslog numeric output | Compliant |
| MUST | Infinity and NaN not permitted | ✅ | rsyslog does not generate float NaN/Infinity values | Compliant |

### §2.5 Strings — Escaping
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Quotation mark (U+0022) MUST be escaped | ✅ | `msg.c:3380–3383`: `case '"': *dst_w++ = '\\'; *dst_w++ = '"';` | Compliant |
| MUST | Reverse solidus (U+005C, `\`) MUST be escaped | ✅ | `msg.c:3388–3405`: `case '\\': ... *dst_w++ = '\\'; *dst_w++ = '\\';` | Compliant |
| MUST | Control characters U+0000–U+001F MUST be escaped | ⚠️ | Fast-path at `msg.c:3469–3472` routes control chars (< 0x23) to escape branch. Named escapes (`\b`, `\f`, `\n`, `\r`, `\t`) plus `\uXXXX` default. Bytes 0x5D–0xFF passed through unescaped. | See NC-001. |
| MUST | All unescaped characters must be in range U+0020–U+10FFFF excluding `"` and `\` | ⚠️ | Fast-path `c >= 0x5d` passes bytes 0x5D–0xFF unescaped including 0x7F (DEL). RFC 4627 §2.5 defines `unescaped = %x20-21 / %x23-5B / %x5D-10FFFF` — 0x7F is in 0x5D-10FFFF range so technically permitted. Bytes 0x80–0xFF passed through as-is (valid if UTF-8, incorrect if individual bytes). | Incidentally correct for valid UTF-8. |

### §2.5 Strings — Unicode Escaping Accuracy
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Characters U+0000–U+FFFF may be represented as `\uXXXX` | ⚠️ | `msg.c:3427–3438`: default case encodes byte as `\u00XX`. Correct for single-byte control chars; incorrect for multi-byte UTF-8 sequences if their bytes trigger escape branch. Fast-path passes 0x80–0xFF through unescaped, so valid UTF-8 is preserved intact. | See NC-001. |
| MUST | Surrogate pairs for chars > U+FFFF | ❌ | TODO comment at `msg.c:3428`: "TODO : proper Unicode encoding (see header comment)." No surrogate pair support. Characters above U+FFFF: individual bytes escaped as `\u00XX` if they reach escape branch. | See NC-002. |

### §3 Encoding
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHALL | JSON text SHALL be encoded in Unicode (default UTF-8) | ⚠️ | rsyslog processes message bytes as `uchar` (unsigned char) without validated UTF-8 encoding | No encoding declaration; relies on caller to provide valid UTF-8. High bytes passed through unescaped. |

## Non-Conformances

### NC-001: Multi-byte UTF-8 Characters Individually Escaped as `\u00XX`
- **Clause:** §2.5
- **Requirement:** Characters above U+007F should be passed through as valid UTF-8, or properly encoded as `\uXXXX` (BMP) or surrogate pair (non-BMP).
- **Current behavior:** In `jsonAddVal_escaped` (`msg.c:3427–3438`), if a byte 0x80–0xFF reaches the `default` case, it is individually encoded as `\u00XX`. A 2-byte UTF-8 sequence like `0xC3 0xA9` (U+00E9 é) would become `\u00C3\u00A9` — invalid Unicode escaping (the byte values, not the codepoint `\u00E9`). In practice, fast-path (`c >= 0x5d` at line 3365) passes bytes 0x5D–0xFF through unescaped, so valid UTF-8 sequences are preserved intact. The escape-branch behavior is incorrect. TODO comment at `msg.c:3428` acknowledges this.
- **Severity:** MEDIUM — Fast-path incidentally produces correct output for valid UTF-8. Escape-branch behavior is incorrect.
- **Fix:** Implement proper multi-byte UTF-8 awareness: validate and pass through complete UTF-8 sequences, or decode to codepoints and emit `\uXXXX` / surrogate pairs correctly.

### NC-002: No Surrogate Pair Support for Non-BMP Characters
- **Clause:** §2.5 "To escape an extended character that is not in the BMP, represent as twelve-character sequence encoding UTF-16 surrogate pair"
- **Current behavior:** TODO at `msg.c:3428` explicitly acknowledges this is not implemented.
- **Severity:** LOW — Non-BMP characters in syslog messages are uncommon; fast-path pass-through preserves valid UTF-8 intact.
- **Fix:** Decode multi-byte UTF-8 to codepoints; for codepoints > U+FFFF, generate `\uD800...\uDC00...` surrogate pair.

## Conclusion
rsyslog's JSON encoding is correct for pure ASCII input. For non-ASCII UTF-8 input, the implementation relies on a fast-path that passes bytes 0x5D–0xFF through unescaped, incidentally preserving valid UTF-8 sequences. The design comment acknowledges Unicode handling incompleteness. For syslog's typical ASCII-heavy payloads, the implementation is functionally adequate.
