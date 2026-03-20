# RFC Reference Library

This directory contains the full text of all RFCs referenced in the rsyslog project,
stored for offline consultation and compliance auditing.

## Index

| File | RFC | Title | Relevance in rsyslog |
|------|-----|-------|----------------------|
| [rfc768.txt](rfc768.txt) | RFC 768 | User Datagram Protocol | Transport for syslog (imudp); referenced in RFC 3164 |
| [rfc791.txt](rfc791.txt) | RFC 791 | Internet Protocol | IP fundamentals; referenced in RFC 3164 |
| [rfc821.txt](rfc821.txt) | RFC 821 | Simple Mail Transfer Protocol | `plugins/ommail/ommail.c` — SMTP output module |
| [rfc822.txt](rfc822.txt) | RFC 822 | Internet Message Format | `plugins/ommail/ommail.c` — email message format |
| [rfc1034.txt](rfc1034.txt) | RFC 1034 | Domain Names — Concepts and Facilities | HOSTNAME field in syslog (STD 13); referenced in RFC 3164 |
| [rfc1035.txt](rfc1035.txt) | RFC 1035 | Domain Names — Implementation and Specification | DNS resolution; referenced in RFC 3164 |
| [rfc1812.txt](rfc1812.txt) | RFC 1812 | Requirements for IP Version 4 Routers | Referenced in RFC 3164 |
| [rfc2234.txt](rfc2234.txt) | RFC 2234 | Augmented BNF for Syntax Specifications (ABNF) | Grammar used in RFC 3164 message format |
| [rfc2253.txt](rfc2253.txt) | RFC 2253 | LDAP — UTF-8 String Representation of DN | `runtime/nsd_gtls.c:857` — TLS certificate DN parsing |
| [rfc2268.txt](rfc2268.txt) | RFC 2268 | RC2 Encryption Algorithm | `runtime/libgcry.c:76` — cipher algorithm mapping |
| [rfc2373.txt](rfc2373.txt) | RFC 2373 | IP Version 6 Addressing Architecture | IPv6 HOSTNAME in syslog; referenced in RFC 3164 |
| [rfc2460.txt](rfc2460.txt) | RFC 2460 | Internet Protocol, Version 6 (IPv6) | IPv6 support; referenced in RFC 3164 |
| [rfc2474.txt](rfc2474.txt) | RFC 2474 | Definition of the Differentiated Services Field (DSCP) | QoS/priority mapping; referenced in RFC 3164 §6.7 |
| [rfc2822.txt](rfc2822.txt) | RFC 2822 | Internet Message Format | `plugins/ommail/ommail.c:228` — RFC 2822 recipient format |
| [rfc3161.txt](rfc3161.txt) | RFC 3161 | Time-Stamp Protocol (TSP) | `runtime/librsksi_read.c` — KSI signature timestamps |
| [rfc3164.txt](rfc3164.txt) | RFC 3164 | The BSD syslog Protocol | **Core syslog format** — `tools/pmrfc3164.c`, `plugins/imtcp/` |
| [rfc3195.txt](rfc3195.txt) | RFC 3195 | Reliable Delivery for syslog | `plugins/im3195/im3195.c` — RFC 3195 input module |
| [rfc3339.txt](rfc3339.txt) | RFC 3339 | Date and Time on the Internet: Timestamps | `template.h:63` — `tplFmtRFC3339Date`; timestamp formatting |
| [rfc3629.txt](rfc3629.txt) | RFC 3629 | UTF-8, a transformation format of ISO 10646 | `plugins/mmutf8fix/mmutf8fix.c:288` — UTF-8 validation |
| [rfc4180.txt](rfc4180.txt) | RFC 4180 | Common Format and MIME Type for CSV | `template.h:128`, `runtime/msg.c:4675` — CSV output format |
| [rfc4627.txt](rfc4627.txt) | RFC 4627 | The application/json Media Type for JSON | `runtime/msg.c:3370` — JSON special sequence handling |
| [rfc5280.txt](rfc5280.txt) | RFC 5280 | Internet X.509 PKI Certificate and CRL Profile | `runtime/nsd_gtls.c:1613` — X.509 certificate validation |
| [rfc5424.txt](rfc5424.txt) | RFC 5424 | The Syslog Protocol | **Core syslog format** — `tools/pmrfc5424.c`, structured syslog |
| [rfc5425.txt](rfc5425.txt) | RFC 5425 | TLS Transport Mapping for Syslog | TLS transport (`imtcp` + stream drivers) |
| [rfc5426.txt](rfc5426.txt) | RFC 5426 | Syslog Protocol over UDP | UDP transport (`imudp`) |
| [rfc6125.txt](rfc6125.txt) | RFC 6125 | Service Identity Verification in PKI / X.509 | `runtime/nsd_gtls.c:1080,1614`, `runtime/netstrm.c:239` — cert identity |
| [rfc6587.txt](rfc6587.txt) | RFC 6587 | Transmission of Syslog Messages over TCP | **TCP framing** — `runtime/tcps_sess.c` (octet-counting + LF modes) |
| [rfc6895.txt](rfc6895.txt) | RFC 6895 | DNS IANA Considerations | `contrib/impcap/dns_parser.c:31` — DNS RCode list |
| [rfc8449.txt](rfc8449.txt) | RFC 8449 | Record Size Limit Extension for TLS | `runtime/nsd_ossl.h:28`, `runtime/nsd_gtls.h:27` — TLS buffer sizing |

## Compliance Audit

| Audit Document | RFC | Status |
|----------------|-----|--------|
| [rfc3164-imtcp-compliance-audit.md](rfc3164-imtcp-compliance-audit.md) | RFC 3164 | ✅ RFC 6587 fully compliant; 4 intentional deviations documented |

## Statistics

- **Total RFCs:** 29
- **Syslog core (format):** RFC 3164, RFC 5424
- **Syslog transport:** RFC 5425 (TLS), RFC 5426 (UDP), RFC 6587 (TCP)
- **Security/PKI:** RFC 5280, RFC 6125, RFC 2268, RFC 8449
- **Data formats:** RFC 3339 (timestamps), RFC 4180 (CSV), RFC 4627 (JSON), RFC 3629 (UTF-8)
- **Network protocols:** RFC 768, RFC 791, RFC 821, RFC 822, RFC 2253, RFC 2373, RFC 2460, RFC 2474
- **DNS:** RFC 1034, RFC 1035, RFC 6895
- **Other:** RFC 1812, RFC 2234, RFC 2822, RFC 3161, RFC 3195
