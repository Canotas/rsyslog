/* fuzz_rfc3164.c - AFL++/libFuzzer harness for RFC 3164 (BSD syslog) message parsing
 *
 * Tests parsing algorithms extracted from tools/pmrfc3164.c:
 *   - PRI parsing
 *   - TIMESTAMP parsing (RFC3164 "Mmm dd hh:mm:ss" format)
 *   - HOSTNAME extraction with validity checking
 *   - TAG parsing (terminated by ':' or SP)
 *
 * RFC 3164 format:
 *   <PRI>TIMESTAMP HOSTNAME TAG: MSG
 *   Example: <34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8
 *
 * Copyright 2024 rsyslog contributors
 * Licensed under Apache License 2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>

typedef unsigned char uchar;

#define CONF_TAG_MAXSIZE      512
#define CONF_HOSTNAME_MAXSIZE 512
#define LOG_MAXPRI 191
#define LOG_PRI_INVLD 192
#define DEFUPRI 13

/* RFC3164 months */
static const char *months[] = {
	"Jan", "Feb", "Mar", "Apr", "May", "Jun",
	"Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
};

/* Parsed RFC3164 message structure */
struct rfc3164_msg {
	int valid;
	unsigned int pri;
	unsigned short facility;
	unsigned short severity;
	int offAfterPRI;
	/* Timestamp fields */
	int ts_valid;
	int ts_month;
	int ts_day;
	int ts_hour;
	int ts_min;
	int ts_sec;
	/* Parsed fields */
	char hostname[CONF_HOSTNAME_MAXSIZE];
	char tag[CONF_TAG_MAXSIZE];
	int msg_offset;
};

/* Parse PRI field */
static int parsePRI(const uchar *msg, int lenMsg, struct rfc3164_msg *result)
{
	unsigned int pri = DEFUPRI;
	const uchar *p = msg;
	int remaining = lenMsg;

	result->offAfterPRI = 0;

	if (remaining > 0 && *p == '<') {
		pri = 0;
		p++;
		remaining--;
		while (remaining > 0 && isdigit((int)*p) && pri <= LOG_MAXPRI) {
			pri = 10 * pri + (*p - '0');
			p++;
			remaining--;
		}
		if (remaining > 0 && *p == '>') {
			p++;
			result->offAfterPRI = (int)(p - msg);
		} else {
			pri = LOG_PRI_INVLD;
			result->offAfterPRI = 0;
		}
		if (pri > LOG_MAXPRI)
			pri = LOG_PRI_INVLD;
	}

	result->pri = pri;
	if (pri != LOG_PRI_INVLD) {
		result->facility = pri >> 3;
		result->severity = pri & 0x07;
	}
	return 0;
}

/* Parse RFC3164 timestamp: "Mmm dd hh:mm:ss" (exactly 15 chars + SP)
 * Returns number of characters consumed, or 0 on failure.
 */
static int parseTimestamp3164(const uchar *p, int len, struct rfc3164_msg *result)
{
	int i, month = -1;

	result->ts_valid = 0;

	/* Need at least "Mmm dd hh:mm:ss " = 16 chars */
	if (len < 16)
		return 0;

	/* Match month abbreviation */
	for (i = 0; i < 12; i++) {
		if (p[0] == (uchar)months[i][0] &&
		    p[1] == (uchar)months[i][1] &&
		    p[2] == (uchar)months[i][2]) {
			month = i;
			break;
		}
	}
	if (month < 0)
		return 0;

	/* Check SP after month */
	if (p[3] != ' ')
		return 0;

	/* Day: either " d" or "dd" */
	int day;
	if (p[4] == ' ' && isdigit((int)p[5])) {
		day = p[5] - '0';
	} else if (isdigit((int)p[4]) && isdigit((int)p[5])) {
		day = (p[4] - '0') * 10 + (p[5] - '0');
	} else {
		return 0;
	}
	if (day < 1 || day > 31)
		return 0;

	/* SP before time */
	if (p[6] != ' ')
		return 0;

	/* hh:mm:ss */
	if (!isdigit((int)p[7]) || !isdigit((int)p[8]) || p[9] != ':' ||
	    !isdigit((int)p[10]) || !isdigit((int)p[11]) || p[12] != ':' ||
	    !isdigit((int)p[13]) || !isdigit((int)p[14]))
		return 0;

	int hour = (p[7] - '0') * 10 + (p[8] - '0');
	int min  = (p[10] - '0') * 10 + (p[11] - '0');
	int sec  = (p[13] - '0') * 10 + (p[14] - '0');

	if (hour > 23 || min > 59 || sec > 60) /* 60 for leap second */
		return 0;

	/* Must be followed by SP (or end of message) */
	if (len > 15 && p[15] != ' ')
		return 0;

	result->ts_valid = 1;
	result->ts_month = month;
	result->ts_day = day;
	result->ts_hour = hour;
	result->ts_min = min;
	result->ts_sec = sec;

	return (len > 15) ? 16 : 15; /* consume SP if present */
}

/* Parse HOSTNAME - extracted from tools/pmrfc3164.c lines 268-326
 * Valid hostname chars: alnum, '.', '_', '-'
 * Optionally: '[', ']' (for IP addresses), '@', '/'
 * Returns number of chars consumed (including trailing SP), 0 if no hostname found.
 */
static int parseHostname(const uchar *p, int len, struct rfc3164_msg *result,
			 int permitSquareBrackets, int permitAtSigns, int permitSlashes)
{
	int i = 0;
	int bHadSBracket = 0;

	result->hostname[0] = '\0';

	if (len <= 0)
		return 0;

	if (permitSquareBrackets && p[0] == '[') {
		bHadSBracket = 1;
		result->hostname[0] = '[';
		i = 1;
	}

	while (i < len
	       && (isalnum((int)p[i]) || p[i] == '.'
		   || p[i] == '_' || p[i] == '-'
		   || (p[i] == ']' && bHadSBracket)
		   || (p[i] == '@' && permitAtSigns)
		   || (p[i] == '/' && permitSlashes))
	       && i < CONF_HOSTNAME_MAXSIZE - 1) {
		result->hostname[i] = p[i];
		i++;
		if (i < len && p[i] == ']')
			break; /* closing bracket */
	}

	if (i == len) {
		/* Message ends right after hostname - valid */
		result->hostname[i] = '\0';
		return i;
	}

	int isHostName = 0;
	if (i > 0) {
		if (bHadSBracket) {
			if (p[i] == ']') {
				result->hostname[i] = ']';
				i++;
				isHostName = 1;
			}
		} else {
			if (isalnum((int)p[i - 1]))
				isHostName = 1;
		}
		if (i < len && p[i] != ' ')
			isHostName = 0;
	}

	if (isHostName) {
		result->hostname[i] = '\0';
		return (i < len && p[i] == ' ') ? i + 1 : i; /* eat SP */
	}

	result->hostname[0] = '\0';
	return 0;
}

/* Parse a full RFC3164 message */
static int parse_rfc3164(const uchar *raw, int rawLen, struct rfc3164_msg *result)
{
	const uchar *p;
	int remaining;
	int consumed;

	if (!raw || rawLen <= 0 || !result)
		return -1;

	memset(result, 0, sizeof(*result));

	/* Step 1: Parse PRI */
	parsePRI(raw, rawLen, result);

	p = raw + result->offAfterPRI;
	remaining = rawLen - result->offAfterPRI;

	if (remaining <= 0) {
		result->msg_offset = result->offAfterPRI;
		result->valid = 1;
		return 0;
	}

	/* Check for headerless message (starts with '{' or '[' after optional whitespace) */
	int ws = 0;
	while (ws < remaining && (p[ws] == ' ' || p[ws] == '\t'))
		ws++;
	if (ws < remaining && (p[ws] == '{' || p[ws] == '[')) {
		result->msg_offset = result->offAfterPRI;
		result->valid = 1;
		return 0;
	}

	/* Step 2: Parse TIMESTAMP */
	consumed = parseTimestamp3164(p, remaining, result);
	if (consumed > 0) {
		p += consumed;
		remaining -= consumed;
	}

	if (remaining <= 0) {
		result->msg_offset = (int)(p - raw);
		result->valid = 1;
		return 0;
	}

	/* Step 3: Parse HOSTNAME */
	consumed = parseHostname(p, remaining, result, 1, 1, 1);
	if (consumed > 0) {
		p += consumed;
		remaining -= consumed;
	}

	if (remaining <= 0) {
		result->msg_offset = (int)(p - raw);
		result->valid = 1;
		return 0;
	}

	/* Step 4: Parse TAG */
	int i = 0;
	const uchar *tp = p;
	int tlen = remaining;
	while (tlen > 0 && *tp != ':' && *tp != ' ' && i < CONF_TAG_MAXSIZE - 2) {
		result->tag[i++] = *tp++;
		tlen--;
	}
	if (tlen > 0 && *tp == ':') {
		tp++;
		tlen--;
		result->tag[i++] = ':';
	}
	result->tag[i] = '\0';
	p = tp;
	remaining = tlen;

	/* Skip leading space in MSG */
	if (remaining > 0 && *p == ' ') {
		p++;
		remaining--;
	}

	result->msg_offset = (int)(p - raw);
	result->valid = 1;
	return 0;
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > 65536)
		return 0;

	uchar *buf = malloc(size + 1);
	if (!buf) return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	struct rfc3164_msg result;
	parse_rfc3164(buf, (int)size, &result);

	free(buf);
	return 0;
}
#else
int main(int argc, char **argv)
{
	uchar buf[65536];
	ssize_t len;

#ifdef __AFL_HAVE_MANUAL_CONTROL
	__AFL_INIT();
	while (__AFL_LOOP(10000)) {
#endif
		len = fread(buf, 1, sizeof(buf) - 1, stdin);
		if (len <= 0) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
			continue;
#else
			return 0;
#endif
		}
		buf[len] = '\0';

		struct rfc3164_msg result;
		parse_rfc3164(buf, (int)len, &result);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
