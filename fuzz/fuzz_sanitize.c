/* fuzz_sanitize.c - AFL++/libFuzzer harness for syslog message sanitization
 *
 * Tests the sanitization algorithm extracted from runtime/parser.c SanitizeMsg().
 * Sanitization handles:
 *   - Trailing NUL removal
 *   - Trailing LF removal
 *   - C-style escape mode: \0, \a, \b, \e, \f, \n, \r, \t, \v, \xHH
 *   - Octal escape mode (default): prefix + 3 octal digits
 *   - Configurable escape prefix character (default '#')
 *   - 8-bit character escaping (> 127) in both modes
 *   - Message truncation at max line length
 *
 * This is security-critical code: improper sanitization can lead to
 * log injection, C string library issues, or buffer overflows.
 *
 * Copyright 2024 rsyslog contributors
 * Licensed under Apache License 2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef unsigned char uchar;

static const char hexdigit[16] = {
	'0', '1', '2', '3', '4', '5', '6', '7',
	'8', '9', 'A', 'B', 'C', 'D', 'E', 'F'
};

/* Configuration flags for sanitization behavior */
struct sanitize_cfg {
	int dropTrailingLF;
	int spaceLFOnReceive;
	int escapeControlChars;
	int escapeControlCharTab;
	int escape8BitChars;
	int escapeCStyle;          /* C-style escape: \n, \t, \xHH etc. */
	uchar escapePrefix;        /* prefix char for octal encoding (default '#') */
	int maxLine;
};

/* SanitizeMsg - extracted from runtime/parser.c lines 356-547
 *
 * Takes a raw message buffer, sanitizes it in-place or into a new buffer.
 * Returns the sanitized message in outBuf (caller must free if != inBuf).
 * Returns the new length in *outLen.
 */
static int SanitizeMsg(uchar *inBuf, int inLen,
		       uchar **outBuf, int *outLen,
		       const struct sanitize_cfg *cfg)
{
	uchar *pszMsg;
	uchar *pDst;
	int lenMsg;
	int iSrc, iDst;
	int maxDest;
	uchar pc;
	uchar szSanBuf[32 * 1024];

	if (!inBuf || inLen <= 0 || !outBuf || !outLen || !cfg)
		return -1;

	pszMsg = inBuf;
	lenMsg = inLen;

	/* Remove trailing NUL */
	if (pszMsg[lenMsg - 1] == '\0') {
		lenMsg--;
	}

	if (lenMsg <= 0) {
		*outBuf = inBuf;
		*outLen = 0;
		return 0;
	}

	/* Remove trailing LF if configured */
	if (cfg->dropTrailingLF && lenMsg > 0 && pszMsg[lenMsg - 1] == '\n') {
		lenMsg--;
		pszMsg[lenMsg] = '\0';
	}

	if (lenMsg <= 0) {
		*outBuf = inBuf;
		*outLen = 0;
		return 0;
	}

	/* Quick scan: check if sanitization is actually needed */
	int bNeedSanitize = 0;
	for (iSrc = 0; iSrc < lenMsg; iSrc++) {
		if (pszMsg[iSrc] < 32) {
			if (cfg->spaceLFOnReceive && pszMsg[iSrc] == '\n') {
				pszMsg[iSrc] = ' '; /* in-place replacement */
			} else if (pszMsg[iSrc] == '\0' || cfg->escapeControlChars) {
				bNeedSanitize = 1;
				if (!cfg->spaceLFOnReceive)
					break;
			}
		} else if (pszMsg[iSrc] > 127 && cfg->escape8BitChars) {
			bNeedSanitize = 1;
			break;
		}
	}

	if (!bNeedSanitize) {
		*outBuf = inBuf;
		*outLen = lenMsg;
		return 0;
	}

	/* Sanitization needed - copy and escape */
	int iMaxLine = cfg->maxLine;
	maxDest = lenMsg * 4; /* message can grow at most four-fold */
	if (maxDest > iMaxLine)
		maxDest = iMaxLine;

	if (maxDest < (int)sizeof(szSanBuf))
		pDst = szSanBuf;
	else {
		pDst = malloc(maxDest + 1);
		if (!pDst)
			return -1;
	}

	/* Back up to last known-good position */
	if (iSrc > 0) {
		iSrc--;
		if (iSrc > maxDest)
			iSrc = maxDest;
		memcpy(pDst, pszMsg, iSrc);
	}

	iDst = iSrc;
	while (iSrc < lenMsg && iDst < maxDest - 3) {
		if ((pszMsg[iSrc] < 32) && (pszMsg[iSrc] != '\t' || cfg->escapeControlCharTab)) {
			/* note: \0 must always be escaped, the rest of the code currently
			 * can not handle it! -- rgerhards, 2009-08-26
			 */
			if (pszMsg[iSrc] == '\0' || cfg->escapeControlChars) {
				if (cfg->escapeCStyle) {
					pDst[iDst++] = '\\';

					switch (pszMsg[iSrc]) {
					case '\0':
						pDst[iDst++] = '0';
						break;
					case '\a':
						pDst[iDst++] = 'a';
						break;
					case '\b':
						pDst[iDst++] = 'b';
						break;
					case '\x1b': /* equivalent to '\e' which is not accepted by XLC */
						pDst[iDst++] = 'e';
						break;
					case '\f':
						pDst[iDst++] = 'f';
						break;
					case '\n':
						pDst[iDst++] = 'n';
						break;
					case '\r':
						pDst[iDst++] = 'r';
						break;
					case '\t':
						pDst[iDst++] = 't';
						break;
					case '\v':
						pDst[iDst++] = 'v';
						break;
					default:
						pDst[iDst++] = 'x';
						pc = pszMsg[iSrc];
						pDst[iDst++] = hexdigit[(pc & 0xF0) >> 4];
						pDst[iDst++] = hexdigit[pc & 0xF];
						break;
					}
				} else {
					/* Octal encoding: prefix + 3 octal digits (the default) */
					pDst[iDst++] = cfg->escapePrefix;
					pDst[iDst++] = '0' + ((pszMsg[iSrc] & 0300) >> 6);
					pDst[iDst++] = '0' + ((pszMsg[iSrc] & 0070) >> 3);
					pDst[iDst++] = '0' + ((pszMsg[iSrc] & 0007));
				}
			}
		} else if (pszMsg[iSrc] > 127 && cfg->escape8BitChars) {
			if (cfg->escapeCStyle) {
				pDst[iDst++] = '\\';
				pDst[iDst++] = 'x';
				pc = pszMsg[iSrc];
				pDst[iDst++] = hexdigit[(pc & 0xF0) >> 4];
				pDst[iDst++] = hexdigit[pc & 0xF];
			} else {
				pDst[iDst++] = cfg->escapePrefix;
				pDst[iDst++] = '0' + ((pszMsg[iSrc] & 0300) >> 6);
				pDst[iDst++] = '0' + ((pszMsg[iSrc] & 0070) >> 3);
				pDst[iDst++] = '0' + ((pszMsg[iSrc] & 0007));
			}
		} else {
			pDst[iDst++] = pszMsg[iSrc];
		}
		++iSrc;
	}

	pDst[iDst] = '\0';

	/* Return sanitized buffer */
	if (pDst == szSanBuf) {
		/* Copy from stack buffer to allocated memory */
		uchar *result = malloc(iDst + 1);
		if (!result)
			return -1;
		memcpy(result, pDst, iDst + 1);
		*outBuf = result;
	} else {
		*outBuf = pDst;
	}
	*outLen = iDst;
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

	/* Test with various sanitization configurations:
	 *   { dropTrailingLF, spaceLFOnReceive, escapeControlChars,
	 *     escapeControlCharTab, escape8BitChars, escapeCStyle, escapePrefix, maxLine }
	 */
	struct sanitize_cfg configs[] = {
		{ 1, 0, 1, 0, 0, 0, '#', 8192 },  /* default: octal escape with '#' prefix */
		{ 1, 0, 1, 1, 1, 0, '#', 8192 },  /* aggressive octal: escape everything */
		{ 1, 0, 1, 0, 0, 1, '#', 8192 },  /* C-style escape: \n, \t, \xHH */
		{ 1, 0, 1, 1, 1, 1, '#', 8192 },  /* C-style + escape 8-bit + tab */
		{ 0, 1, 0, 0, 0, 0, '#', 8192 },  /* space-LF mode */
		{ 1, 0, 1, 0, 0, 0, '\\', 8192 }, /* octal with backslash prefix */
		{ 1, 0, 1, 0, 1, 0, '#', 256  },  /* small max line, octal mode */
	};

	for (int i = 0; i < 7; i++) {
		uchar *inCopy = malloc(size + 1);
		if (!inCopy) continue;
		memcpy(inCopy, buf, size + 1);

		uchar *outBuf = NULL;
		int outLen = 0;
		int ret = SanitizeMsg(inCopy, (int)size, &outBuf, &outLen, &configs[i]);
		if (ret == 0 && outBuf != inCopy)
			free(outBuf);
		free(inCopy);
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

		/* Make a working copy (sanitization modifies in-place) */
		uchar *work = malloc(len + 1);
		if (!work) return 1;
		memcpy(work, buf, len + 1);

		struct sanitize_cfg cfg = { 1, 0, 1, 1, 1, 0, '#', 8192 };
		uchar *outBuf = NULL;
		int outLen = 0;

		SanitizeMsg(work, (int)len, &outBuf, &outLen, &cfg);
		if (outBuf != work)
			free(outBuf);
		free(work);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
