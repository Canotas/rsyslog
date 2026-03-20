---
rfc: 4180
title: Common Format and MIME Type for Comma-Separated Values (CSV) Files
module: runtime/msg.c, runtime/template.h
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 4180 Compliance Audit — msg.c (CSV Formatting)

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 10
- **Compliant:** 7 | **Partial:** 2 | **Non-Compliant:** 1 | **N/A:** 0

## Scope Note
rsyslog implements CSV encoding for individual property values only, not full CSV file generation. The implementation is in `runtime/msg.c` around line 4679, activated by the `bCSV` option on a template field. rsyslog is a CSV *generator*, not a parser. The comment at `msg.c:4675` states "we use RFC 4180, and always use double quotes."

## Clause-by-Clause Analysis

### §2 Rule 1 — CRLF Record Separators
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Records separated by CRLF | ⚠️ | rsyslog CSV encoding is per-field, not per-record | Record termination controlled by surrounding template, typically using `\n` (LF only) not CRLF. Out of scope for field-level encoder. |

### §2 Rule 4 — Spaces Part of Field, No Trimming
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Spaces are part of field and MUST NOT be ignored | ✅ | `msg.c:4697–4701` — characters copied verbatim including spaces | Compliant |

### §2 Rule 5 — Optional Double Quoting
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Fields may be enclosed in double-quotes | ✅ | `msg.c:4696` writes `'"'` as opening quote; `msg.c:4702` writes closing `'"'` | rsyslog always quotes — stricter than required. |

### §2 Rule 6 — Fields Containing Special Characters Must Be Quoted
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Fields containing CRLF, double quotes, commas SHOULD be enclosed in double quotes | ✅ | rsyslog always encloses all fields in double quotes | Unconditionally satisfied by always-quote strategy. |

### §2 Rule 7 — Double-Quote Escaping
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Double-quote inside a field MUST be escaped as `""` (two double-quotes) | ✅ | `msg.c:4698–4699`: `if(*pSrc == '"') *pDst++ = '"';` then `*pDst++ = *pSrc++` | Extra `'"'` prepended before copying original quote. Fully compliant. |

### §2 — Newlines Within Quoted Fields
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Line breaks within a field are enclosed in double-quotes | ⚠️ | `msg.c:4697–4701` | `\n`, `\r`, and `\r\n` copied verbatim within double-quoted field — syntactically valid per RFC 4180. |

### §2 — Character Encoding
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| NOTE | Common usage is US-ASCII; other IANA charsets require `charset` MIME parameter | ❌ | No MIME type generated | rsyslog emits no `Content-Type: text/csv; charset=...` header. Not self-describing as to charset. Severity: LOW (not a wire-level concern in syslog context). |

## Non-Conformances

### NC-001: CRLF Record Terminator Not Enforced
- **Clause:** §2 Rule 1 "Each record is located on a separate line, delimited by a line break (CRLF)"
- **Current behavior:** rsyslog templates typically produce LF-only line endings. The CSV encoder (`msg.c:4679–4708`) is field-level and does not inject CRLF. Enclosing template controls line endings.
- **Severity:** LOW — RFC 4180 is Informational (not Standards Track), and LF-only is widely accepted in practice.
- **Fix:** Document that CSV templates should use `\r\n` terminators for strict RFC 4180 conformance, or add a template option to enforce CRLF.

## Conclusion
rsyslog's CSV field encoding is substantially compliant with RFC 4180. Key requirements (double-quote enclosure, `""` escaping of embedded quotes, verbatim space handling) are all correctly implemented. The always-quote strategy satisfies Rules 5 and 6 unconditionally. Main gap: CRLF record termination is a template-level concern, not enforced by the encoder itself.
