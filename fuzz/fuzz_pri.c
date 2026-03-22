/* fuzz_pri.c - AFL++/libFuzzer harness for syslog PRI field parsing
 *
 * Tests the PRI parsing algorithm extracted from runtime/parser.c ParsePRI().
 * The PRI field format is: <PRIORITY> where PRIORITY = facility*8 + severity
 * Valid range: 0-191 (facility 0-23, severity 0-7)
 *
 * Copyright 2024 rsyslog contributors
 * Licensed under Apache License 2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>

/* Constants from rsyslog runtime/rsyslog.h */
#define LOG_MAXPRI 191  /* facility(23) * 8 + severity(7) */
#define LOG_PRI_INVLD 192
#define DEFUPRI 13      /* LOG_USER|LOG_NOTICE = (1<<3)|5 */
#define LOG_INVLD (LOG_PRI_INVLD << 3)

typedef unsigned int syslog_pri_t;
typedef unsigned char uchar;

/* Parsed result structure */
struct pri_result {
	syslog_pri_t pri;
	int offAfterPRI;   /* offset where content after PRI starts */
	unsigned short iFacility;
	unsigned short iSeverity;
};

/* ParsePRI - extracted from runtime/parser.c lines 553-586
 * Parses the PRI field from a raw syslog message.
 * Returns 0 on success, -1 on error.
 */
static int ParsePRI(const uchar *msg, int lenMsg, struct pri_result *result)
{
	syslog_pri_t pri;

	if (msg == NULL || lenMsg <= 0 || result == NULL)
		return -1;

	pri = DEFUPRI;
	result->offAfterPRI = 0;

	if (*msg == '<') {
		pri = 0;
		const uchar *p = msg + 1;
		int remaining = lenMsg - 1;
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
		result->iFacility = pri >> 3;
		result->iSeverity = pri & 0x07;
	} else {
		result->iFacility = LOG_INVLD >> 3;
		result->iSeverity = LOG_PRI_INVLD;
	}
	return 0;
}

#ifdef FUZZ_LIBFUZZER
/* libFuzzer entry point */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > 65536)
		return 0;

	/* Ensure NUL-terminated input */
	uchar *buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	struct pri_result result;
	ParsePRI(buf, (int)size, &result);

	/* Exercise the result to prevent optimization */
	if (result.pri != LOG_PRI_INVLD) {
		volatile unsigned short f = result.iFacility;
		volatile unsigned short s = result.iSeverity;
		(void)f; (void)s;
	}

	free(buf);
	return 0;
}

#else
/* AFL++ entry point - reads from stdin */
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

		struct pri_result result;
		ParsePRI(buf, (int)len, &result);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
