---
rfc: 768
title: User Datagram Protocol
module: plugins/imudp/imudp.c, runtime/net.c
status: COMPLIANT
date: 2026-03-20
---
# RFC 768 — User Datagram Protocol

## Scope Assessment
rsyslog is a UDP _consumer_ (receiver), not a UDP _implementer_. The OS kernel provides the complete UDP stack. rsyslog uses the POSIX socket API and delegates all UDP wire-level behavior entirely to the kernel. rsyslog does set several socket-level options that touch the UDP receive path.

## Direct Implementation Responsibilities
- Port binding via `net.create_udp_socket`
- Configurable receive buffer size (`SO_RCVBUF` / `SO_RCVBUFFORCE`)
- Non-blocking mode (`O_NONBLOCK`) on server sockets
- `SO_REUSEADDR`, `SO_BSDCOMPAT`, `IP_FREEBIND`
- `recvmsg()` / `recvmmsg()` for datagram reception with source address capture

## Clause-by-Clause Analysis

### UDP Header Fields
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| Protocol | UDP datagrams received, not constructed | N/A | imudp.c:535, 621 | rsyslog is a receiver; kernel handles framing |
| Source Port | Returned via `sockaddr_storage` | ✅ | imudp.c:531, 617 | Captured for ACL/logging |
| Destination Port | Bound via `bind()` | ✅ | net.c:1416 | Default port 514 |
| Checksum | Verified by kernel | N/A | OS stack | rsyslog does not touch checksum |
| Length | `lenRcvBuf` is payload size | ✅ | imudp.c:428 | Zero-length discarded explicitly |

## Non-Conformances
None identified.

## Verdict: COMPLIANT
