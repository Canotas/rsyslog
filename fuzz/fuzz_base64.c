/* fuzz_base64.c - AFL++/libFuzzer harness for base64 decoding
 *
 * Tests the base64_decode_len and base64_decode functions extracted from
 * grammar/rainerscript.c (lines 2918-2994). These are public domain
 * implementations from:
 *   https://en.wikibooks.org/wiki/Algorithm_Implementation/Miscellaneous/Base64#C_2
 *
 * The harness exercises both functions with arbitrary input, including
 * valid base64, malformed input, missing/extra padding, whitespace,
 * and binary data.
 *
 * Copyright 2024 rsyslog contributors
 * Licensed under Apache License 2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* base64_decode_len - predict decoded length (for allocation)
 * Extracted from grammar/rainerscript.c line 2918.
 */
static int
base64_decode_len(const char *str)
{
	int len;

	len = strlen(str);
	while (len && str[len - 1] == '=') {
		len--;
	}

	return len * 3 / 4;
}

/* base64 lookup table.
 * From https://en.wikibooks.org/wiki/Algorithm_Implementation/Miscellaneous/Base64#C_2
 * This code is public domain.
 */
static const unsigned char base64_table[] = {
	66,66,66,66,66,66,66,66,66,66,64,66,66,66,66,66,66,66,66,66,66,66,66,66,66,
	66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,62,66,66,66,63,52,53,
	54,55,56,57,58,59,60,61,66,66,66,65,66,66,66, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
	10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,66,66,66,66,66,66,26,27,28,
	29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,66,66,
	66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,
	66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,
	66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,
	66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,
	66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,66,
	66,66,66,66,66,66
};

/* base64_decode - decode base64 data
 * From https://en.wikibooks.org/wiki/Algorithm_Implementation/Miscellaneous/Base64#C_2
 * This code is public domain.
 * Extracted from grammar/rainerscript.c line 2953.
 */
static int base64_decode (char *in, size_t inLen, unsigned char *out, size_t *outLen) {
	char *end = in + inLen;
	char iter = 0;
	uint32_t buf = 0;
	size_t len = 0;

	while (in < end) {
		unsigned char c = base64_table[(unsigned char)*in++];

		switch (c) {
			case 64: continue;      /* skip whitespace */
			case 66:    return 1;   /* invalid input, return error */
			case 65:                /* = char, pad character, end of data */
				in = end;
				continue;
			default:
				buf = buf << 6 | c;
				iter++; // increment the number of iteration
				/* If the buffer is full, split it into bytes */
				if (iter == 4) {
					if ((len += 3) > *outLen) return 1; /* buffer overflow */
					*(out++) = (buf >> 16) & 255;
					*(out++) = (buf >> 8) & 255;
					*(out++) = buf & 255;
					buf = 0; iter = 0;
				}
		}
	}

	if (iter == 3) {
		if ((len += 2) > *outLen) return 1; /* buffer overflow */
		*(out++) = (buf >> 10) & 255;
		*(out++) = (buf >> 2) & 255;
	}
	else if (iter == 2) {
		if (++len > *outLen) return 1; /* buffer overflow */
		*(out++) = (buf >> 4) & 255;
	}

	*outLen = len; /* modify to reflect the actual output size */
	return 0;
}

/* Run a single fuzz iteration: feed data to both base64 functions. */
static void fuzz_one(const uint8_t *data, size_t size)
{
	/* NUL-terminate for base64_decode_len (it uses strlen) */
	char *input = malloc(size + 1);
	if (!input)
		return;
	memcpy(input, data, size);
	input[size] = '\0';

	/* Exercise base64_decode_len */
	int predicted = base64_decode_len(input);

	/* Allocate output buffer based on predicted length.
	 * Use predicted + 4 so there is room even if prediction is short;
	 * the decoder has its own outLen overflow check.
	 */
	size_t outBufSize = (size_t)predicted + 4;
	unsigned char *outBuf = malloc(outBufSize);
	if (!outBuf) {
		free(input);
		return;
	}

	/* Test 1: decode with outLen = predicted length (may be tight) */
	size_t outLen = (size_t)predicted;
	int rc = base64_decode(input, size, outBuf, &outLen);

	/* Test 2: decode with generous outLen */
	outLen = outBufSize;
	rc = base64_decode(input, size, outBuf, &outLen);

	/* Test 3: decode with zero outLen (tests overflow path) */
	outLen = 0;
	rc = base64_decode(input, size, outBuf, &outLen);

	/* Prevent optimizing away results */
	(void)rc;
	(void)predicted;

	free(outBuf);
	free(input);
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
