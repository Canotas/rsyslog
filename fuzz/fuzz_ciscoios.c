/* fuzz_ciscoios.c - AFL++/libFuzzer harness for Cisco IOS syslog parser
 *
 * Tests the Cisco IOS syslog message parser extracted from
 * plugins/pmciscoios/pmciscoios.c parse2() (lines 144-266).
 *
 * Cisco IOS format:
 *   [MSGCOUNTER: ][ORIGIN: ]TIMESTAMP %TAG: MESSAGE
 *
 * Optional fields:
 *   - MSGCOUNTER: sequence of digits followed by ": "
 *   - ORIGIN: hostname/IP (when present.origin is set) followed by ": "
 *   - XR RSP: extra fields before/after timestamp (when present.xr is set)
 *
 * The timestamp parsing is simplified here since the original relies on
 * rsyslog's datetime.ParseTIMESTAMP3164. We extract the structural parsing
 * logic (counter, origin, tag, delimiters) faithfully.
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

#define CONF_HOSTNAME_MAXSIZE 512
#define TAG_MAXSIZE 512

/* Parsed Cisco IOS message structure */
struct ciscoios_msg {
	int valid;           /* 1 if parse succeeded */
	long long msgcounter;
	char origin[CONF_HOSTNAME_MAXSIZE];
	int origin_len;
	char tag[TAG_MAXSIZE];
	int tag_len;
	int msg_offset;      /* offset to start of MSG content */
	int ts_offset;       /* offset where timestamp region begins */
	int ts_len;          /* length consumed by timestamp region */
};

/* RFC3164-style months for simplified timestamp recognition */
static const char *months[] = {
	"Jan", "Feb", "Mar", "Apr", "May", "Jun",
	"Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
};

/* Simplified RFC3164 timestamp parse: "Mmm dd hh:mm:ss"
 * Returns number of chars consumed, 0 on failure.
 * The real rsyslog parser (datetime.ParseTIMESTAMP3164) is more flexible;
 * this approximation covers the structural aspects needed for fuzzing.
 */
static int parseTimestamp3164(const uchar *p, int len)
{
	int i, month = -1;

	/* Need at least "Mmm dd hh:mm:ss" = 15 chars */
	if (len < 15)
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

	if (p[3] != ' ')
		return 0;

	/* Day: " d" or "dd" */
	if (p[4] == ' ' && isdigit((int)p[5])) {
		/* single digit day */
	} else if (isdigit((int)p[4]) && isdigit((int)p[5])) {
		/* double digit day */
	} else {
		return 0;
	}

	if (p[6] != ' ')
		return 0;

	/* hh:mm:ss */
	if (!isdigit((int)p[7]) || !isdigit((int)p[8]) || p[9] != ':' ||
	    !isdigit((int)p[10]) || !isdigit((int)p[11]) || p[12] != ':' ||
	    !isdigit((int)p[13]) || !isdigit((int)p[14]))
		return 0;

	/* The original parser also strips ": " after the timestamp.
	 * Consume the 15 timestamp chars. If followed by ": " consume that too.
	 */
	int consumed = 15;
	if (len > consumed && p[consumed] == ' ')
		consumed++;
	/* The original note says "date parser strips ': '", handle it */
	if (len >= consumed + 2 && p[consumed] == ':' && p[consumed + 1] == ' ')
		consumed += 2;

	return consumed;
}

/* parse_ciscoios - standalone Cisco IOS syslog parser
 *
 * Faithfully reproduces the parse2() logic from pmciscoios.c.
 * The bOriginPresent and bXrPresent flags control optional field parsing.
 *
 * Returns 0 on successful parse, -1 on failure.
 */
static int parse_ciscoios(const uchar *msg, int lenMsg,
			  int bOriginPresent, int bXrPresent,
			  struct ciscoios_msg *result)
{
	const uchar *p2parse;
	int remaining;
	int i;

	if (!msg || lenMsg <= 0 || !result)
		return -1;

	memset(result, 0, sizeof(*result));

	p2parse = msg;
	remaining = lenMsg;

	/* Parse MESSAGE COUNTER: digits followed by ": " */
	result->msgcounter = 0;
	while (remaining > 0 && (*p2parse >= '0' && *p2parse <= '9')) {
		result->msgcounter = result->msgcounter * 10 + *p2parse - '0';
		++p2parse;
		--remaining;
	}

	/* Delimiter check: ": " */
	if (remaining < 2 || *p2parse != ':' || *(p2parse + 1) != ' ') {
		return -1;
	}
	p2parse += 2;
	remaining -= 2;

	/* ORIGIN (optional) */
	if (bOriginPresent) {
		result->origin_len = 0;
		while (remaining > 1
		       && !(*p2parse == ':' && *(p2parse + 1) == ' ')
		       && result->origin_len < (int)sizeof(result->origin) - 1) {
			result->origin[result->origin_len++] = *p2parse++;
			--remaining;
		}
		result->origin[result->origin_len] = '\0';

		/* Delimiter check */
		if (remaining < 2 || *(p2parse + 1) != ' ') {
			return -1;
		}
		p2parse += 2;
		remaining -= 2;
	}

	/* XR RSP pre-timestamp (optional): skip to ':' */
	if (bXrPresent) {
		while (remaining > 1 && *p2parse != ':') {
			--remaining;
			++p2parse;
		}
		if (remaining < 2) {
			return -1;
		}
		p2parse += 1;
		remaining -= 1;
	}

	/* TIMESTAMP: skip leading '*' or '.' (clock not authoritative) */
	if (remaining > 0 && (p2parse[0] == '*' || p2parse[0] == '.')) {
		p2parse++;
		remaining--;
	}

	result->ts_offset = (int)(p2parse - msg);
	int ts_consumed = parseTimestamp3164(p2parse, remaining);
	if (ts_consumed > 0) {
		result->ts_len = ts_consumed;
		p2parse += ts_consumed;
		remaining -= ts_consumed;
	} else {
		/* Timestamp parse failed */
		return -1;
	}

	/* XR RSP post-timestamp (optional): skip to '%' */
	if (bXrPresent) {
		while (remaining > 1 && *p2parse != '%') {
			--remaining;
			p2parse++;
		}
		if (remaining < 2) {
			return -1;
		}
	}

	/* TAG: must start with '%' */
	if (remaining < 1 || *p2parse != '%') {
		return -1;
	}

	i = 0;
	while (remaining > 0 && *p2parse != ':' && *p2parse != ' '
	       && i < (int)sizeof(result->tag) - 2) {
		result->tag[i++] = *p2parse++;
		--remaining;
	}

	/* XR adjusts past extra char before delimiter */
	if (bXrPresent && remaining > 0) {
		p2parse++;
		remaining--;
	}

	/* Delimiter check: ": " after tag */
	if (remaining < 2 || *p2parse != ':' || *(p2parse + 1) != ' ') {
		return -1;
	}

	++p2parse;
	--remaining;
	result->tag[i++] = ':';
	result->tag[i] = '\0';
	result->tag_len = i;

	/* MSG starts after the ": " (p2parse now points at ' ' after ':') */
	if (remaining > 0 && *p2parse == ' ') {
		p2parse++;
		remaining--;
	}
	result->msg_offset = (int)(p2parse - msg);
	result->valid = 1;
	return 0;
}

/* Run a single fuzz iteration with all flag combinations */
static void fuzz_one(const uint8_t *data, size_t size)
{
	uchar *buf = malloc(size + 1);
	if (!buf)
		return;
	memcpy(buf, data, size);
	buf[size] = '\0';

	struct ciscoios_msg result;

	/* Test all four combinations of optional field flags */
	parse_ciscoios(buf, (int)size, 0, 0, &result);
	parse_ciscoios(buf, (int)size, 1, 0, &result);
	parse_ciscoios(buf, (int)size, 0, 1, &result);
	parse_ciscoios(buf, (int)size, 1, 1, &result);

	free(buf);
}

#ifdef FUZZ_LIBFUZZER
/* libFuzzer entry point */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > 65536)
		return 0;

	fuzz_one(data, size);
	return 0;
}

#else
/* AFL++ entry point - reads from stdin */
int main(int argc, char **argv)
{
	uint8_t buf[65536];
	ssize_t len;
	(void)argc; (void)argv;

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

		fuzz_one(buf, (size_t)len);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
