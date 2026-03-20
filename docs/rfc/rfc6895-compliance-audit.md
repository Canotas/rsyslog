---
rfc: 6895
title: DNS IANA Considerations
module: contrib/impcap/dns_parser.c
status: PARTIAL
date: 2026-03-20
---
# RFC 6895 — DNS IANA Considerations

## Scope Assessment
Directly referenced at `contrib/impcap/dns_parser.c:31`. Parser implements RCODE, RRTYPE, and CLASS name tables from IANA DNS assignments. rsyslog's obligation is to correctly represent IANA-assigned values.

## Clause-by-Clause Analysis

### §2.3 RCODE Assignment
| RCODE | RFC 6895 Name | dns_parser.c Name | Status |
|-------|--------------|-------------------|--------|
| 0 | NoError | "NoError" | ✅ |
| 1 | FormErr | "FormErr" | ✅ |
| 2 | ServFail | "ServFail" | ✅ |
| 3 | NXDomain | "NXDomain" | ✅ |
| 4 | NotImp | "NotImp" | ✅ |
| 5 | Refused | "Refused" | ✅ |
| 6 | YXDomain | "YXDomain" | ✅ |
| 7 | YXRRSet | "YXRRSet" | ✅ |
| 8 | NXRRSet | "NXRRSet" | ✅ |
| 9 | NotAuth | "NotAuth" | ✅ |
| 10 | NotZone | "NotZone" | ✅ |
| 11–15 | Unassigned | "" (empty strings) | ✅ |
| 16 | BADVERS/BADSIG | "BADVERS\|BADSIG" | ✅ (dead code — unreachable via 4-bit header field) |
| 17–22 | BADKEY…BADTRUNC | Correct names | ✅ (dead code — need EDNS0 OPT RR parsing) |

### §2.1 Z Bit Reserved
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Z MUST be zero | Enforced | ✅ | dns_parser.c:254–260 | Packet aborted if non-zero |

### §3.2 CLASS Assignment
| QCLASS | Name | Status | Notes |
|--------|------|--------|-------|
| 1 IN | ✅ | dns_parser.c:196 | |
| 2 CS (obsolete) | ⚠️ | Missing; returns "UNKNOWN" | Obsolete per RFC 1035 |
| 3 CH | ✅ | dns_parser.c:198 | |
| 4 HS | ✅ | dns_parser.c:200 | |
| 254 NONE | ✅ | dns_parser.c:202 | |
| 255 ANY | ✅ | dns_parser.c:204 | |

### §3.1 RRTYPE Table
| Clause | Requirement | Status | Notes |
|--------|-------------|--------|-------|
| RRTYPE name mapping | Correct numeric assignments | ⚠️ | Comment misalignment starting at TLSA(52); array index may be correct but comments are wrong |
| Extended RCODEs 16+ | Require EDNS0 OPT RR parsing | ❌ | Not implemented; entries 16–22 unreachable via 4-bit header RCODE field |

## Non-Conformances

### NC-001: Extended RCODEs unreachable (structural gap)
- **Clause:** §2.3
- **Requirement:** Extended RCODEs 16–22 are conveyed via EDNS0 OPT RR
- **Current behavior:** `reply_code = flags & 0b1111` limits values to 0–15; entries 16–22 in `dns_rcodes[]` are dead code
- **Severity:** LOW (passive parser limitation; core RCODE 0–15 handling is correct)
- **Fix:** Parse EDNS0 OPT RR in additional section to surface extended RCODEs

### NC-002: RRTYPE table comment misalignment
- **Clause:** §3.1
- **Requirement:** RRTYPE values must match IANA DNS Parameters registry
- **Current behavior:** Comments from TLSA(52) onward are numerically misaligned; may indicate copy-paste errors during manual table assembly
- **Severity:** LOW (affects only documentation/audit confidence, not runtime behavior if indices are correct)
- **Fix:** Audit and regenerate `dns_types[]` against current IANA DNS Parameters registry

### NC-003: CS class (2) missing
- **Clause:** §3.2
- **Severity:** LOW (obsolete class)

## Verdict: PARTIAL
