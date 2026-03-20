---
rfc: 2474
title: Definition of the Differentiated Services Field (DSCP)
module: plugins/omudpspoof/omudpspoof.c
status: COMPLIANT
date: 2026-03-20
---
# RFC 2474 — Differentiated Services Field (DSCP)

## Scope Assessment
RFC 2474 is referenced in RFC 3164 §6.7 which RECOMMENDS setting Minimize-Delay TOS for syslog. rsyslog does not set any TOS/DSCP value on its sockets. `omudpspoof` sets TOS=0 (valid default). This is a SHOULD-level recommendation, not a MUST.

## Clause-by-Clause Analysis

### §3 DS Field
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Application may set DSCP | No mandatory obligation | N/A | No `IP_TOS` setsockopt found | rsyslog does not set DSCP on normal sockets |
| RFC 3164 §6.7 SHOULD | Recommend Minimize-Delay TOS | ⚠️ | omudpspoof.c:440; no `IP_TOS` on regular sockets | Unimplemented but not a MUST |
| omudpspoof TOS=0 | Valid default value | ✅ | omudpspoof.c:440 | Routine/default; RFC 2474 allows this |

## Non-Conformances
None normatively required. RFC 3164 §6.7 TOS recommendation is unimplemented but not mandatory.

## Verdict: COMPLIANT
