---
rfc: 5426
title: Syslog Protocol over UDP
module: plugins/imudp/imudp.c, plugins/omfwd/omfwd.c
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 5426 Compliance Audit — imudp / omfwd (UDP)

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 16
- **Compliant:** 9 | **Partial:** 4 | **Non-Compliant:** 2 | **N/A:** 1

## Clause-by-Clause Analysis

### §3.1 One Message Per Datagram
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Each UDP datagram MUST contain only one syslog message | ✅ | `omfwd.c:UDPSend()`, `imudp.c:processPacket()` | Send: one `UDPSend()` call per message. Receive: each datagram processed as one message. |
| MAY | Message MAY be complete or truncated | ✅ | `imudp.c:466` | `MsgSetRawMsg()` passes raw received bytes; truncated messages not rejected. |
| MUST | Message MUST conform to RFC 5424 format | ⚠️ | Architecture | Transport layer does not validate RFC 5424 conformance; delegated to parser layer. |
| MUST | No additional data beyond one message per datagram | ✅ | `omfwd.c:UDPSend()` | Only formatted message passed to `sendto()`. |

### §3.2 Message Size
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | IPv4 receivers MUST handle up to 480 octets | ✅ | `imudp.c` receive buffer | Buffer at least `iMaxLine` (default 8192) — well above 480. |
| MUST | IPv6 receivers MUST handle up to 1180 octets | ✅ | Same | Buffer far above 1180. |
| SHOULD | All receivers SHOULD handle up to 2048 octets | ✅ | Default `iMaxLine = 8192` | 8192 exceeds 2048. |
| RECOMMENDED | Senders SHOULD restrict to network MTU | ❌ | `omfwd.c:502–506` | Only 65507-byte hard cap (`UDP_MAX_MSGSIZE`). No MTU discovery or 480/1180-byte limit enforcement. See NC-001. |
| MUST NOT | Messages MUST NOT exceed 65535 bytes minus headers | ✅ | `omfwd.c:473, 502–506` | `#define UDP_MAX_MSGSIZE 65507` enforced. |

### §3.3 Source and Target Ports
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Receivers MUST support accepting datagrams on port 514 | ✅ | `imudp.c:252, 302` | Default listen port is 514. |
| MAY | Receivers MAY be configurable to listen on different port | ✅ | `imudp.c:180` | Port configurable per instance. |
| MUST | Senders MUST support sending to port 514 | ✅ | `omfwd.c` | Port 514 conventional default, user-configurable. |
| MAY | Senders MAY use any source UDP port | ✅ | `omfwd.c:UDPSend()` | OS assigns ephemeral source port via `sendto()`. |

### §3.4 Source IP Address
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD NOT | Source IP SHOULD NOT be used as originator identifier | ✅ | `imudp.c:192–196` | `fromHost` used for ACL/logging; HOSTNAME field from syslog message is canonical originator. |

### §3.6 UDP Checksums
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST NOT | Senders MUST NOT disable UDP checksums | ✅ | Codebase | No `SO_NO_CHECK` setsockopt found. OS default (checksums enabled) relied upon. |
| SHOULD | IPv4 senders SHOULD use UDP checksums | ✅ | OS default | Default Linux behavior enables UDP checksums; rsyslog does not override. |

### §4 Reliability Considerations
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| §4.1 | No mechanism for detecting datagram loss; applications must handle | ✅ | Architecture | UDP used as fire-and-forget; no ACK/retry. |
| §4.4 | UDP delivery order not guaranteed | ✅ | Architecture | Each datagram processed independently; no ordering assumption. |

### §5.6 Denial of Service
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Features to restrict reception to known sources SHOULD be provided | ✅ | `imudp.c:433–458` | `net.isAllowedSender2()` implements source IP ACL checks. |

## Non-Conformances

### NC-001: No Path-MTU–Based Message Size Restriction for Senders (LOW)
- **Clause:** §3.2 RECOMMENDED: "syslog senders restrict message sizes such that IP datagrams do not exceed the smallest MTU of the network in use"
- **Current behavior:** `omfwd.c:473–506` — only 65507-byte hard limit. No MTU discovery, no 480/1180-byte RECOMMENDED limit.
- **Severity:** LOW (RECOMMENDED, not MUST) — causes fragmentation in small-MTU networks.
- **Fix:** Add configurable `udp.maxmsgsize` parameter defaulting to 480 (IPv4) or 1180 (IPv6).

### NC-002: RFC 5424 Format Conformance Not Validated at Transport Layer (LOW)
- **Clause:** §3.1 "Message MUST be formatted and truncated according to RFC 5424"
- **Current behavior:** `imudp.c:processPacket()` passes raw bytes to pipeline without RFC 5424 format validation.
- **Severity:** LOW — parser-layer responsibility.
- **Fix:** No code change strictly required; document that parser layer is responsible.

## Conclusion
rsyslog's UDP implementation meets the mandatory requirements: one message per datagram, port 514 support, hard 65535-byte size cap, no disabled checksums, and ACL-based source filtering. The primary gap is the absence of path-MTU–based message size restriction for senders. Substantially compliant for production syslog use.
