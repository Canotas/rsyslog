/* fuzz_rfc5424.c - AFL++/libFuzzer harness for RFC 5424 syslog message parsing
 *
 * Tests parsing algorithms extracted from tools/pmrfc5424.c:
 *   - parseRFCField()          (space-delimited field parser)
 *   - parseRFCStructuredData() (structured data parser with escape handling)
 *   - Full RFC5424 message parsing pipeline
 *
 * RFC 5424 format:
 *   <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP MSG
 *   Example: <165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47
 *            [exampleSDID@32473 iut="3" eventSource="Application"] An application event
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

#define FIELD_MAX 8192
#define SD_MAX   32768

/* parseRFCField - extracted from tools/pmrfc5424.c lines 80-108
 * Parses a space-delimited field from an RFC5424 message.
 * Returns 0 on success, 1 if field is not properly SP-terminated.
 */
static int parseRFCField(uchar **pp2parse, uchar *pResult, int *pLenStr, int maxResult)
{
	uchar *p2parse;
	int iRet = 0;
	int written = 0;

	if (pp2parse == NULL || *pp2parse == NULL || pResult == NULL)
		return 1;

	p2parse = *pp2parse;

	while (*pLenStr > 0 && *p2parse != ' ' && written < maxResult - 1) {
		*pResult++ = *p2parse++;
		--(*pLenStr);
		written++;
	}

	if (*pLenStr > 0 && *p2parse == ' ') {
		++p2parse;
		--(*pLenStr);
	} else {
		iRet = 1;
	}
	*pResult = '\0';

	*pp2parse = p2parse;
	return iRet;
}

/* parseRFCStructuredData - extracted from tools/pmrfc5424.c lines 123-193
 * Parses structured data field: either "-" (NIL) or "[SD-ID param=value ...]"
 * Handles escaped \] within structured data elements.
 * Returns 0 on success, 1 on parse error.
 */
static int parseRFCStructuredData(uchar **pp2parse, uchar *pResult, int *pLenStr, int maxResult)
{
	uchar *p2parse;
	int bCont = 1;
	int iRet = 0;
	int lenStr;
	int written = 0;

	if (pp2parse == NULL || *pp2parse == NULL || pResult == NULL)
		return 1;

	p2parse = *pp2parse;
	lenStr = *pLenStr;

	if (lenStr == 0 || (*p2parse != '[' && *p2parse != '-'))
		return 1;

	if (*p2parse == '-') {
		if (written < maxResult - 1)
			*pResult++ = '-';
		++p2parse;
		--lenStr;
		written++;
	} else {
		while (bCont && written < maxResult - 2) {
			if (lenStr < 2) {
				if (lenStr > 0 && *p2parse == ']') {
					*pResult++ = *p2parse;
					p2parse++;
					lenStr--;
					written++;
					bCont = 0;
				} else {
					iRet = 1;
					bCont = 0;
				}
			} else if (*p2parse == '\\' && *(p2parse + 1) == ']') {
				/* escaped closing bracket */
				*pResult++ = *p2parse++;
				*pResult++ = *p2parse++;
				lenStr -= 2;
				written += 2;
			} else if (*p2parse == ']' && *(p2parse + 1) == ' ') {
				/* end of structured data element */
				*pResult++ = *p2parse;
				p2parse += 1;
				lenStr -= 1;
				written++;
				bCont = 0;
			} else {
				*pResult++ = *p2parse++;
				--lenStr;
				written++;
			}
		}
	}

	if (lenStr > 0 && *p2parse == ' ') {
		++p2parse;
		--lenStr;
	} else {
		iRet = 1;
	}
	*pResult = '\0';

	*pp2parse = p2parse;
	*pLenStr = lenStr;
	return iRet;
}

/* Parsed RFC5424 message structure */
struct rfc5424_msg {
	int valid;
	unsigned int pri;
	char timestamp[256];
	char hostname[256];
	char appname[256];
	char procid[256];
	char msgid[256];
	char sd[SD_MAX];
	int msg_offset;
};

/* Parse a full RFC5424 message
 * Combines PRI parsing + version check + all field parsing
 */
static int parse_rfc5424(const uchar *raw, int rawLen, struct rfc5424_msg *result)
{
	uchar *p2parse;
	int lenMsg;
	unsigned int pri = 13; /* DEFUPRI */

	if (!raw || rawLen < 4 || !result)
		return -1;

	memset(result, 0, sizeof(*result));

	p2parse = (uchar *)raw;
	lenMsg = rawLen;

	/* Parse PRI */
	if (*p2parse == '<') {
		pri = 0;
		p2parse++;
		lenMsg--;
		while (lenMsg > 0 && isdigit((int)*p2parse) && pri <= 191) {
			pri = 10 * pri + (*p2parse - '0');
			p2parse++;
			lenMsg--;
		}
		if (lenMsg > 0 && *p2parse == '>') {
			p2parse++;
			lenMsg--;
		} else {
			result->valid = 0;
			return -1;
		}
		if (pri > 191)
			pri = 192; /* LOG_PRI_INVLD */
	}
	result->pri = pri;

	/* Check version - must be "1 " */
	if (lenMsg < 2 || p2parse[0] != '1' || p2parse[1] != ' ') {
		result->valid = 0;
		return -1; /* Not RFC5424 */
	}
	p2parse += 2;
	lenMsg -= 2;

	/* TIMESTAMP */
	if (lenMsg >= 2 && p2parse[0] == '-' && p2parse[1] == ' ') {
		strcpy(result->timestamp, "-");
		p2parse += 2;
		lenMsg -= 2;
	} else {
		parseRFCField(&p2parse, (uchar *)result->timestamp, &lenMsg, sizeof(result->timestamp));
	}

	/* HOSTNAME */
	parseRFCField(&p2parse, (uchar *)result->hostname, &lenMsg, sizeof(result->hostname));

	/* APP-NAME */
	parseRFCField(&p2parse, (uchar *)result->appname, &lenMsg, sizeof(result->appname));

	/* PROCID */
	parseRFCField(&p2parse, (uchar *)result->procid, &lenMsg, sizeof(result->procid));

	/* MSGID */
	parseRFCField(&p2parse, (uchar *)result->msgid, &lenMsg, sizeof(result->msgid));

	/* STRUCTURED-DATA */
	parseRFCStructuredData(&p2parse, (uchar *)result->sd, &lenMsg, sizeof(result->sd));

	/* MSG offset */
	result->msg_offset = (int)(p2parse - raw);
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

	struct rfc5424_msg result;
	parse_rfc5424(buf, (int)size, &result);

	/* Also exercise individual parsers with raw input */
	uchar fieldBuf[FIELD_MAX];
	uchar *p = buf;
	int len = (int)size;
	parseRFCField(&p, fieldBuf, &len, FIELD_MAX);

	uchar sdBuf[SD_MAX];
	p = buf;
	len = (int)size;
	parseRFCStructuredData(&p, sdBuf, &len, SD_MAX);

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

		struct rfc5424_msg result;
		parse_rfc5424(buf, (int)len, &result);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
