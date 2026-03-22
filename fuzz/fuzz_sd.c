/* fuzz_sd.c - AFL++/libFuzzer harness for RFC 5424 STRUCTURED-DATA parsing
 *
 * Focused fuzzer for the structured data parser extracted from
 * tools/pmrfc5424.c parseRFCStructuredData(). This is a high-value
 * target because SD has complex nesting and escape rules.
 *
 * SD format:
 *   "-"                                          (NIL / empty)
 *   "[sdid param=\"value\" param=\"value\"]"      (single element)
 *   "[sdid1 p=\"v\"][sdid2 p=\"v\"]"              (multiple elements)
 *   Escaped: \] within values, \" within values, \\ literal backslash
 *
 * Copyright 2024 rsyslog contributors
 * Licensed under Apache License 2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef unsigned char uchar;

#define SD_MAX 65536

/* parseRFCStructuredData - extracted from tools/pmrfc5424.c lines 123-193
 * Handles:
 *   - NIL value "-"
 *   - Bracket-delimited elements with escape sequences
 *   - Multiple sequential elements [id1 ...][id2 ...]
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
		if (written < maxResult - 1) {
			*pResult++ = '-';
			written++;
		}
		++p2parse;
		--lenStr;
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
				*pResult++ = *p2parse++;
				*pResult++ = *p2parse++;
				lenStr -= 2;
				written += 2;
			} else if (*p2parse == ']' && *(p2parse + 1) == ' ') {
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

/* Extended SD parser - handles multiple consecutive SD elements
 * This tests a more complex scenario where multiple [element]
 * blocks are parsed sequentially (as per RFC 5424 ABNF).
 */
static int parseMultiSD(const uchar *input, int len, uchar *output, int maxOut)
{
	uchar *p = (uchar *)input;
	int remaining = len;
	uchar *out = output;
	int totalWritten = 0;
	int iterations = 0;

	if (len == 0 || !input || !output)
		return -1;

	/* Handle NIL case */
	if (*p == '-') {
		output[0] = '-';
		output[1] = '\0';
		return 1;
	}

	/* Parse consecutive SD elements */
	while (remaining > 0 && *p == '[' && iterations < 100) {
		uchar sdBuf[SD_MAX];
		int ret = parseRFCStructuredData(&p, sdBuf, &remaining, SD_MAX);

		int sdLen = (int)strlen((char *)sdBuf);
		if (totalWritten + sdLen < maxOut - 1) {
			memcpy(out + totalWritten, sdBuf, sdLen);
			totalWritten += sdLen;
		}

		if (ret != 0)
			break;
		iterations++;
	}

	output[totalWritten] = '\0';
	return totalWritten;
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

	/* Test single SD element parser */
	uchar sdOut[SD_MAX];
	uchar *p = buf;
	int len = (int)size;
	parseRFCStructuredData(&p, sdOut, &len, SD_MAX);

	/* Test multi SD parser */
	uchar multiOut[SD_MAX];
	parseMultiSD(buf, (int)size, multiOut, SD_MAX);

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

		uchar sdOut[SD_MAX];
		uchar *p = buf;
		int plen = (int)len;
		parseRFCStructuredData(&p, sdOut, &plen, SD_MAX);

		uchar multiOut[SD_MAX];
		parseMultiSD(buf, (int)len, multiOut, SD_MAX);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
