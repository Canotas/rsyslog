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
#include <assert.h>

typedef unsigned char uchar;

/* parseRFCField - extracted from tools/pmrfc5424.c lines 80-108
 * Parses a space-delimited field from an RFC5424 message.
 * The caller must ensure that the provided buffer is large enough
 * to hold the to be extracted value.
 * Returns 0 on success, 1 if field is not properly SP-terminated.
 */
static int parseRFCField(uchar **pp2parse, uchar *pResult, int *pLenStr)
{
	uchar *p2parse;
	int iRet = 0;

	assert(pp2parse != NULL);
	assert(*pp2parse != NULL);
	assert(pResult != NULL);

	p2parse = *pp2parse;

	/* this is the actual parsing loop */
	while(*pLenStr > 0 && *p2parse != ' ') {
		*pResult++ = *p2parse++;
		--(*pLenStr);
	}

	if(*pLenStr > 0 && *p2parse == ' ') {
		++p2parse; /* eat SP, but only if not at end of string */
		--(*pLenStr);
	} else {
		iRet = 1; /* there MUST be an SP! */
	}
	*pResult = '\0';

	/* set the new parse pointer */
	*pp2parse = p2parse;
	return iRet;
}

/* parseRFCStructuredData - extracted from tools/pmrfc5424.c lines 123-193
 * Parses structured data field: either "-" (NIL) or "[SD-ID param=value ...]"
 * Handles escaped \] within structured data elements.
 * Returns 0 on success, 1 on parse error.
 */
static int parseRFCStructuredData(uchar **pp2parse, uchar *pResult, int *pLenStr)
{
	uchar *p2parse;
	int bCont = 1;
	int iRet = 0;
	int lenStr;

	assert(pp2parse != NULL);
	assert(*pp2parse != NULL);
	assert(pResult != NULL);

	p2parse = *pp2parse;
	lenStr = *pLenStr;

	/* this is the actual parsing loop
	 * Remeber: structured data starts with [ and includes any characters
	 * until the first ] followed by a SP. There may be spaces inside
	 * structured data. There may also be \] inside the structured data, which
	 * do NOT terminate an element.
	 */
	if(lenStr == 0 || (*p2parse != '[' && *p2parse != '-'))
		return 1; /* this is NOT structured data! */

	if(*p2parse == '-') { /* empty structured data? */
		*pResult++ = '-';
		++p2parse;
		--lenStr;
	} else {
		while(bCont) {
			if(lenStr < 2) {
				/* we now need to check if we have only structured data */
				if(lenStr > 0 && *p2parse == ']') {
					*pResult++ = *p2parse;
					p2parse++;
					lenStr--;
					bCont = 0;
				} else {
					iRet = 1; /* this is not valid! */
					bCont = 0;
				}
			} else if(*p2parse == '\\' && *(p2parse+1) == ']') {
				/* this is escaped, need to copy both */
				*pResult++ = *p2parse++;
				*pResult++ = *p2parse++;
				lenStr -= 2;
			} else if(*p2parse == ']' && *(p2parse+1) == ' ') {
				/* found end, just need to copy the ] and eat the SP */
				*pResult++ = *p2parse;
				p2parse += 1;
				lenStr -= 1;
				bCont = 0;
			} else {
				*pResult++ = *p2parse++;
				--lenStr;
			}
		}
	}

	if(lenStr > 0 && *p2parse == ' ') {
		++p2parse; /* eat SP, but only if not at end of string */
		--lenStr;
	} else {
		iRet = 1; /* there MUST be an SP! */
	}
	*pResult = '\0';

	/* set the new parse pointer */
	*pp2parse = p2parse;
	*pLenStr = lenStr;
	return iRet;
}

/* Parsed RFC5424 message structure */
struct rfc5424_msg {
	int valid;
	unsigned int pri;
	char *timestamp;
	char *hostname;
	char *appname;
	char *procid;
	char *msgid;
	char *sd;
	int msg_offset;
};

/* Parse a full RFC5424 message
 * Combines PRI parsing + version check + all field parsing.
 * Like the original, allocates a single work buffer (lenMsg + 1) that is
 * large enough to hold any individual field, so no bounds check is needed.
 */
static int parse_rfc5424(const uchar *raw, int rawLen, struct rfc5424_msg *result)
{
	uchar *p2parse;
	uchar *pBuf;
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

	/* Now get us some memory we can use as a work buffer while parsing.
	 * We simply allocated a buffer sufficiently large to hold all of the
	 * message, so we can not run into any troubles. I think this is
	 * wiser than to use individual buffers.
	 */
	pBuf = malloc(lenMsg + 1);
	if (!pBuf)
		return -1;

	/* TIMESTAMP */
	if (lenMsg >= 2 && p2parse[0] == '-' && p2parse[1] == ' ') {
		result->timestamp = strdup("-");
		p2parse += 2;
		lenMsg -= 2;
	} else {
		parseRFCField(&p2parse, pBuf, &lenMsg);
		result->timestamp = strdup((char *)pBuf);
	}

	/* HOSTNAME */
	parseRFCField(&p2parse, pBuf, &lenMsg);
	result->hostname = strdup((char *)pBuf);

	/* APP-NAME */
	parseRFCField(&p2parse, pBuf, &lenMsg);
	result->appname = strdup((char *)pBuf);

	/* PROCID */
	parseRFCField(&p2parse, pBuf, &lenMsg);
	result->procid = strdup((char *)pBuf);

	/* MSGID */
	parseRFCField(&p2parse, pBuf, &lenMsg);
	result->msgid = strdup((char *)pBuf);

	/* STRUCTURED-DATA */
	parseRFCStructuredData(&p2parse, pBuf, &lenMsg);
	result->sd = strdup((char *)pBuf);

	/* MSG offset */
	result->msg_offset = (int)(p2parse - raw);
	result->valid = 1;

	free(pBuf);
	return 0;
}

static void free_rfc5424_msg(struct rfc5424_msg *result)
{
	if (!result) return;
	free(result->timestamp);
	free(result->hostname);
	free(result->appname);
	free(result->procid);
	free(result->msgid);
	free(result->sd);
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
	free_rfc5424_msg(&result);

	/* Also exercise individual parsers with raw input.
	 * Allocate buffers of (size + 1) like the original does with
	 * pBuf = malloc(lenMsg + 1), so they are always large enough.
	 */
	uchar *fieldBuf = malloc(size + 1);
	if (fieldBuf) {
		uchar *p = buf;
		int len = (int)size;
		parseRFCField(&p, fieldBuf, &len);
		free(fieldBuf);
	}

	uchar *sdBuf = malloc(size + 1);
	if (sdBuf) {
		uchar *p = buf;
		int len = (int)size;
		parseRFCStructuredData(&p, sdBuf, &len);
		free(sdBuf);
	}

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
		free_rfc5424_msg(&result);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
