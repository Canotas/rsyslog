---
rfc: 1035
title: Domain Names — Implementation and Specification
module: contrib/impcap/dns_parser.c
status: PARTIAL
date: 2026-03-20
---
# RFC 1035 — Domain Names — Implementation and Specification

## Scope Assessment
`contrib/impcap/dns_parser.c` is a partial DNS packet parser for passive capture. It directly implements RFC 1035 message format parsing (header §4.1.1, question section §4.1.2). It does **not** implement DNS compression, answer/authority/additional section parsing, or serve as a resolver.

## Clause-by-Clause Analysis

### §4.1.1 Header Section Format
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| ID field (16-bit) | Extract transaction ID | ✅ | dns_parser.c:237–238 | `ntohs()` applied |
| QR bit | Extract query/response flag | ✅ | dns_parser.c:246 | `(flags >> 15) & 0b1` |
| OPCODE (bits 11-14) | Extract opcode | ✅ | dns_parser.c:250 | `(flags >> 11) & 0b1111` |
| Z bit reserved | MUST be zero | ✅ | dns_parser.c:254–260 | Checked; packet aborted if non-zero |
| RCODE (bits 0-3) | Extract response code | ✅ | dns_parser.c:263 | `flags & 0b1111` |
| QDCOUNT/ANCOUNT/NSCOUNT/ARCOUNT | Extract counts | ✅ | dns_parser.c:269–284 | `ntohs()` applied on all |

### §4.1.2 Question Section — QNAME parsing
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| QNAME as length-prefixed labels | Parse label format | ⚠️ | dns_parser.c:298–332 | Uses `strnlen` not proper label traversal |
| QNAME max 255 octets | Enforce size limit | ✅ | dns_parser.c:300 | `if (query_size >= 256)` |
| Label max 63 octets | Enforce per-label limit | ❌ | dns_parser.c:315–328 | No per-label length check |
| QTYPE (16-bit) | Extract query type | ✅ | dns_parser.c:338 | `ntohs()` applied |
| QCLASS (16-bit) | Extract query class | ✅ | dns_parser.c:344 | `ntohs()` applied |

### §4.1.4 Message Compression
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Pointer compression (0xC0 prefix) | Resolvers MUST handle | ❌ | dns_parser.c:315–330 | Not implemented; compressed names silently misread |

## Non-Conformances

### NC-001: DNS compression pointer not handled
- **Clause:** §4.1.4
- **Requirement:** DNS name compression via pointer (two high bits = 11) MUST be handled
- **Current behavior:** `strnlen()`-based QNAME parser will misinterpret pointer bytes as label data, producing garbage for compressed names
- **Severity:** MEDIUM (impcap passive capture only; no active protocol violation)
- **Fix:** Implement label-by-label traversal with pointer detection in `dns_parser.c`

### NC-002: Per-label 63-byte limit not enforced
- **Clause:** §2.3.4
- **Requirement:** Each DNS label MUST be ≤63 octets
- **Current behavior:** Only total QNAME length (255 bytes) is checked, not individual label lengths
- **Severity:** LOW (passive parser, no active protocol violation)
- **Fix:** Add label length validation in the QNAME parsing loop

## Verdict: PARTIAL
