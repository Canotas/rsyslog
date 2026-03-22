/* fuzz_sanitize.c - AFL++/libFuzzer harness for syslog message sanitization
 *
 * Tests the sanitization algorithm extracted from runtime/parser.c SanitizeMsg().
 * Sanitization handles:
 *   - Trailing NUL removal
 *   - Trailing LF removal
 *   - NUL byte escaping to "#000"
 *   - Control character escaping (< 32) to "#xHH"
 *   - 8-bit character escaping (> 127) to "#xHH"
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
		if ((pszMsg[iSrc] < 32) &&
		    (pszMsg[iSrc] != '\t' || cfg->escapeControlCharTab)) {
			/* Escape control character to #xHH */
			if (pszMsg[iSrc] == '\0') {
				/* NUL -> "#000" */
				pDst[iDst++] = '#';
				pDst[iDst++] = '0';
				pDst[iDst++] = '0';
				if (iDst < maxDest)
					pDst[iDst++] = '0';
			} else {
				/* Other control chars -> "#xHH" */
				pDst[iDst++] = '#';
				if (iDst < maxDest - 2) {
					pDst[iDst++] = hexdigit[(pszMsg[iSrc] >> 4) & 0x0f];
					pDst[iDst++] = hexdigit[pszMsg[iSrc] & 0x0f];
				}
			}
		} else if (pszMsg[iSrc] > 127 && cfg->escape8BitChars) {
			/* Escape 8-bit chars -> "#xHH" */
			pDst[iDst++] = '#';
			if (iDst < maxDest - 2) {
				pDst[iDst++] = hexdigit[(pszMsg[iSrc] >> 4) & 0x0f];
				pDst[iDst++] = hexdigit[pszMsg[iSrc] & 0x0f];
			}
		} else {
			pDst[iDst++] = pszMsg[iSrc];
		}
		iSrc++;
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

	/* Test with various sanitization configurations */
	struct sanitize_cfg configs[] = {
		{ 1, 0, 1, 0, 0, 8192 },  /* default: drop LF, escape ctrl, no tab escape */
		{ 1, 0, 1, 1, 1, 8192 },  /* aggressive: escape everything */
		{ 0, 1, 0, 0, 0, 8192 },  /* space-LF mode */
		{ 1, 0, 1, 0, 0, 256  },  /* small max line */
	};

	for (int i = 0; i < 4; i++) {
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

		struct sanitize_cfg cfg = { 1, 0, 1, 1, 1, 8192 };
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
