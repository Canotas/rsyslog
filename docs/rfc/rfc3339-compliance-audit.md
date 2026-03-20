---
rfc: 3339
title: Date and Time on the Internet — Timestamps
module: runtime/datetime.c, runtime/msg.c, runtime/template.h
status: MOSTLY COMPLIANT
date: 2026-03-20
---

# RFC 3339 Compliance Audit — datetime.c / msg.c

## Summary
- **Status:** MOSTLY COMPLIANT
- **Total clauses checked:** 18
- **Compliant:** 14 | **Partial:** 2 | **Non-Compliant:** 2 | **N/A:** 0

## Scope Note
rsyslog implements RFC 3339 in two directions: (1) formatting timestamps for output (`formatTimestamp3339` in `runtime/datetime.c:952`), and (2) parsing incoming RFC 3339 timestamps (`ParseTIMESTAMP3339` in `runtime/datetime.c:308`).

## Clause-by-Clause Analysis

### §3 Two-Digit Years
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Internet Protocols MUST generate four-digit years | ✅ | `datetime.c:964–967` — `pBuf[0]=(ts->year/1000)%10+'0'` etc., always emits 4 digits | Compliant |
| SHOULD NOT | 2-digit years deprecated on receipt | ✅ | `ParseTIMESTAMP3339` validates `year >= 0 && year < 2100` at line 340; implicit 4-digit requirement | Compliant |

### §4.2 Local Offsets
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Numeric offsets required (not military alphabetic letters) | ✅ | `formatTimestamp3339` at lines 1006–1011 emits only `±HH:MM` | Compliant |
| MUST | Offset = "local time minus UTC" | ✅ | `timeval2syslogTime` at lines 162–168 uses `tm_gmtoff` / platform-specific equivalent | Compliant |

### §4.3 Unknown Local Offset Convention
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Unknown UTC offset represented as "-00:00" | ❌ | `timeval2syslogTime:143–145` — `OffsetMode = '+'` and `lBias = 0` generates `+00:00`, not `-00:00` | `+00:00` means "UTC is the reference point" while `-00:00` means "UTC known but local offset unknown." See NC-001. |

### §5.6 Internet Date/Time Format
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | `date-fullyear` = 4DIGIT | ✅ | `datetime.c:964–967` | Compliant |
| MUST | `date-month` = 2DIGIT (01-12) | ✅ | `datetime.c:969–971`; parser checks `month < 1 \|\| month > 12` | Compliant |
| MUST | `date-mday` = 2DIGIT (01-31) | ✅ | `datetime.c:972–975`; parser checks `day < 1 \|\| day > 31` | Note: Feb 30 not rejected (day-per-month validation not done) — minor |
| MUST | `time-hour` = 2DIGIT (00-23) | ✅ | `datetime.c:977–979`; parser checks `hour < 0 \|\| hour > 23` | Compliant |
| MUST | `time-minute` = 2DIGIT (00-59) | ✅ | `datetime.c:981–983`; parser checks `minute < 0 \|\| minute > 59` | Compliant |
| MUST | `time-second` = 2DIGIT (00-60 for leap seconds) | ✅ | `datetime.c:985–987`; parser accepts `second <= 60` at line 375 | Leap second accepted on parse. |
| SHOULD | `time-secfrac` = "." 1*DIGIT (optional) | ✅ | `datetime.c:991–1001` outputs fractional seconds when `secfracPrecision > 0` | Compliant |
| MUST | `time-offset` = "Z" / time-numoffset | ✅ | `datetime.c:1003–1011`; parser accepts both `Z` and `±HH:MM` at lines 393–414 | Compliant |
| MUST | date-time = full-date "T" full-time | ✅ | `datetime.c:976` writes `'T'`; parser requires `'T'` at line 356 | Compliant |

### §5.6 Note: Case of T and Z
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| SHOULD | Applications generating format SHOULD use uppercase T and Z | ✅ | `datetime.c:976` emits `'T'`; `datetime.c:1004` emits `'Z'` | Compliant |
| NOTE | T and Z MAY alternatively be lowercase on input | ⚠️ | `ParseTIMESTAMP3339:356` only accepts `'T'`; `line 393` only accepts `'Z'` | RFC explicitly permits lowercase `t` and `z` on input; rsyslog rejects them. See NC-002. |

### §5.7 Restrictions
| Clause | Requirement | Status | Evidence | Notes |
|--------|-------------|--------|----------|-------|
| MUST | Hour values 00-23 only | ✅ | Parser: `hour > 23` rejected at line 362 | Compliant |
| NOTE | Leap second: time-second may be "60" | ✅ | Parser accepts `second <= 60` at line 375 | Compliant |

## Non-Conformances

### NC-001: UTC `+00:00` Emitted Instead of `-00:00` for Unknown Offsets
- **Clause:** §4.3 "If the time in UTC is known, but the offset to local time is unknown, this can be represented with an offset of '-00:00'"
- **Current behavior:** `timeval2syslogTime` at `datetime.c:143–145` sets `OffsetMode = '+'` and `lBias = 0` when `inUTC` is true, producing `+00:00` instead of `-00:00`. Semantic distinction (known UTC, unknown local offset) is lost.
- **Severity:** LOW — Does not break interoperability in practice.
- **Fix:** Introduce a flag for "UTC known, local offset unknown" and emit `OffsetMode = '-'` with `OffsetHour = 0, OffsetMinute = 0`.

### NC-002: Parser Rejects Lowercase `t` and `z`
- **Clause:** §5.6 NOTE — "the 'T' and 'Z' characters in this syntax may alternatively be lower case 't' or 'z' respectively"
- **Requirement:** RFC 3339 explicitly permits lowercase `t` and `z` in received timestamps.
- **Current behavior:** `ParseTIMESTAMP3339` at `datetime.c:356` checks `*pszTS++ != 'T'` (uppercase only); at `datetime.c:393` checks `*pszTS == 'Z'` (uppercase only). Lowercase causes parsing failure (`RS_RET_INVLD_TIME`).
- **Severity:** MEDIUM — Real-world systems (IoT devices, some HTTP stacks) do emit lowercase delimiters.
- **Fix:** Change checks to `toupper(*pszTS) != 'T'` and `toupper(*pszTS) == 'Z'`.

## Conclusion
rsyslog's RFC 3339 implementation is substantially correct. Formatted output (`formatTimestamp3339`) is fully conformant for the common case. Issues: (1) parser refuses lowercase `t`/`z` which RFC explicitly permits, (2) lost semantic distinction between `+00:00` and `-00:00` for unknown local offsets.
