/* fuzz_tcpframe.c - AFL++/libFuzzer harness for TCP octet-counting/octet-stuffing framing
 *
 * Tests the TCP framing state machine extracted from runtime/tcps_sess.c processDataRcvd().
 * The state machine has four states:
 *   - eAtStrtFram:       at start of a new frame
 *   - eInOctetCnt:       parsing the decimal octet count prefix
 *   - eInMsg:            receiving message body bytes
 *   - eInMsgTruncating:  discarding bytes after message exceeded maxLine
 *
 * Two framing modes:
 *   - TCP_FRAMING_OCTET_STUFFING (LF-delimited, traditional BSD syslog)
 *   - TCP_FRAMING_OCTET_COUNTING (RFC 5425 length-prefixed)
 *
 * The harness feeds fuzz input byte-by-byte to the extracted state machine,
 * exactly as the real code processes bytes from a TCP stream.
 *
 * Copyright 2024 rsyslog contributors
 * Licensed under Apache License 2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ---------- types and constants extracted from rsyslog headers ---------- */

typedef unsigned char uchar;

enum tcp_framing_e {
	TCP_FRAMING_OCTET_STUFFING = 0,   /* traditional LF-delimited */
	TCP_FRAMING_OCTET_COUNTING = 1    /* RFC 5425 octet count */
};

enum inputState_e {
	eAtStrtFram,
	eInOctetCnt,
	eInMsg,
	eInMsgTruncating
};

#define TCPSRV_NO_ADDTL_DELIMITER -1

/* Simulated server config -- mirrors tcpsrv_t fields used by the state machine */
struct srv_config {
	int bDisableLFDelim;         /* if 1, LF does not delimit in stuffing mode */
	int addtlFrameDelim;         /* additional frame delimiter char, or -1 */
	int discardTruncatedMsg;     /* 1 = truncate (enter eInMsgTruncating), 0 = split */
	int maxFrameSize;            /* max frame size for octet-counted mode */
};

/* Simulated session state -- mirrors tcps_sess_t fields used by the state machine */
struct sess_state {
	enum inputState_e inputState;
	enum tcp_framing_e eFraming;
	int iOctetsRemain;
	int iMsg;                    /* current write position in message buffer */
	int iMaxLine;                /* max message size */
	int bSuppOctetFram;          /* support octet-counted framing */
	int bSPFramingFix;           /* Cisco ASA SP-after-LF workaround */
	uchar *pMsg;                 /* message buffer */
	struct srv_config *pSrv;
	int nMsgsSubmitted;          /* counter: how many messages were "submitted" */
};

/* ---------- the state machine, extracted from processDataRcvd() ---------- */

/*
 * Simulate message submission. In the real code this calls
 * defaultDoSubmitMessage() which hands the buffer off to the rsyslog core.
 * Here we just reset the message buffer position and bump a counter.
 */
static void submitMessage(struct sess_state *s)
{
	s->nMsgsSubmitted++;
	s->iMsg = 0;
}

/*
 * Process a single received byte through the TCP framing state machine.
 * This is a faithful extraction of processDataRcvd() from
 * runtime/tcps_sess.c lines 355-503.
 *
 * Differences from the original:
 *   - rsyslog object/macro boilerplate removed (DEFiRet, ISOBJ_TYPE_assert, etc.)
 *   - defaultDoSubmitMessage() replaced with submitMessage() stub
 *   - prop.GetString() / LogError() calls in the octet-count terminator path
 *     replaced with no-ops (they do not affect state transitions)
 *   - FINALIZE/goto replaced with early return
 *
 * The actual state transition logic, arithmetic, and boundary checks are
 * preserved exactly as they appear in the original.
 */
static void processDataRcvd(struct sess_state *s, const char c)
{
	if(s->inputState == eAtStrtFram) {
		if(c >= '0' && c <= '9' && s->bSuppOctetFram) {
			s->inputState = eInOctetCnt;
			s->iOctetsRemain = 0;
			s->eFraming = TCP_FRAMING_OCTET_COUNTING;
		} else if(c == ' ' && s->bSPFramingFix) {
			/* Cisco ASA SP-after-LF workaround: ignore SP at frame start */
			return;
		} else {
			s->inputState = eInMsg;
			s->eFraming = TCP_FRAMING_OCTET_STUFFING;
		}
	}

	if(s->inputState == eInMsg) {
		if((   ((c == '\n') && !s->pSrv->bDisableLFDelim)
		   || ((s->pSrv->addtlFrameDelim != TCPSRV_NO_ADDTL_DELIMITER)
		        && (c == s->pSrv->addtlFrameDelim))
		   ) && s->eFraming == TCP_FRAMING_OCTET_STUFFING) {
			/* record delimiter in stuffing mode */
			submitMessage(s);
			s->inputState = eAtStrtFram;
		} else {
			/* copy byte to message buffer -- for BOTH framing modes */
			if(s->iMsg < s->iMaxLine) {
				*(s->pMsg + s->iMsg++) = c;
			} else {
				/* message exceeds max size: flush and either truncate or split */
				submitMessage(s);
				if(s->pSrv->discardTruncatedMsg == 1) {
					if (s->eFraming == TCP_FRAMING_OCTET_COUNTING) {
						s->iOctetsRemain--;
						if (s->iOctetsRemain == 0) {
							s->inputState = eAtStrtFram;
							return;
						}
					}
					s->inputState = eInMsgTruncating;
					return;
				}
			}
		}

		if(s->eFraming == TCP_FRAMING_OCTET_COUNTING) {
			/* end-of-frame via octet counting */
			s->iOctetsRemain--;
			if(s->iOctetsRemain < 1) {
				submitMessage(s);
				s->inputState = eAtStrtFram;
			}
		}
	} else if(s->inputState == eInMsgTruncating) {
		if(s->eFraming == TCP_FRAMING_OCTET_COUNTING) {
			s->iOctetsRemain--;
			if(s->iOctetsRemain < 1) {
				s->inputState = eAtStrtFram;
			}
		} else {
			if(    ((c == '\n') && !s->pSrv->bDisableLFDelim)
			    || ((s->pSrv->addtlFrameDelim != TCPSRV_NO_ADDTL_DELIMITER)
			         && (c == s->pSrv->addtlFrameDelim))
			    ) {
				s->inputState = eAtStrtFram;
			}
		}
	} else {
		/* eInOctetCnt: parsing the decimal length prefix */
		if(c >= '0' && c <= '9') {
			if(s->iOctetsRemain <= 200000000) {
				s->iOctetsRemain = s->iOctetsRemain * 10 + c - '0';
			}
			if(s->iMsg < s->iMaxLine) {
				*(s->pMsg + s->iMsg++) = c;
			}
		} else {
			/* non-digit terminates the octet count (should be SP) */
			/* In the real code this path logs errors and checks props.
			 * The state-relevant logic is preserved below. */
			if(s->iOctetsRemain < 1) {
				/* invalid zero-length frame: fall back to stuffing */
				s->eFraming = TCP_FRAMING_OCTET_STUFFING;
			} else if(s->iOctetsRemain > s->pSrv->maxFrameSize) {
				/* frame too large: fall back to stuffing */
				s->eFraming = TCP_FRAMING_OCTET_STUFFING;
			} else {
				s->iMsg = 0;
			}
			s->inputState = eInMsg;
		}
	}
}

/* ---------- harness plumbing ---------- */

/*
 * Use the first byte of fuzz input to select a configuration variant,
 * then feed the remaining bytes through the state machine one at a time.
 *
 * Config byte layout (bit flags):
 *   bit 0: bSuppOctetFram    (support octet-counted framing)
 *   bit 1: bDisableLFDelim   (disable LF as delimiter)
 *   bit 2: discardTruncatedMsg (1 = truncate, 0 = split)
 *   bit 3: bSPFramingFix     (Cisco ASA SP workaround)
 *   bit 4: addtlFrameDelim   (if set, use '\0' as additional delimiter)
 *   bits 5-7: iMaxLine index (selects message buffer size)
 */
static void runStateMachine(const uint8_t *data, size_t size)
{
	if(size < 2)
		return;

	uint8_t cfg = data[0];
	data++;
	size--;

	/* Derive configuration from the config byte */
	struct srv_config srv;
	srv.bDisableLFDelim      = (cfg >> 1) & 1;
	srv.discardTruncatedMsg  = (cfg >> 2) & 1;
	srv.addtlFrameDelim      = (cfg & 0x10) ? '\0' : TCPSRV_NO_ADDTL_DELIMITER;

	/* Select a small set of maxLine sizes to exercise boundary conditions.
	 * Keep them small so the fuzzer can reach overflow/truncation paths quickly. */
	static const int maxLineSizes[] = { 8, 32, 64, 128, 256, 512, 1024, 8192 };
	int iMaxLine = maxLineSizes[(cfg >> 5) & 0x07];

	srv.maxFrameSize = iMaxLine * 2;  /* allow some frames larger than maxLine */

	uchar *msgBuf = (uchar *)malloc(iMaxLine + 1);
	if(!msgBuf)
		return;

	struct sess_state sess;
	memset(&sess, 0, sizeof(sess));
	sess.inputState     = eAtStrtFram;
	sess.eFraming       = TCP_FRAMING_OCTET_STUFFING;
	sess.iOctetsRemain  = 0;
	sess.iMsg           = 0;
	sess.iMaxLine       = iMaxLine;
	sess.bSuppOctetFram = cfg & 1;
	sess.bSPFramingFix  = (cfg >> 3) & 1;
	sess.pMsg           = msgBuf;
	sess.pSrv           = &srv;
	sess.nMsgsSubmitted = 0;

	/* Feed each byte through the state machine, exactly as the real
	 * TCPSessDataRcvd() loop does for bytes arriving on the wire. */
	for(size_t i = 0; i < size; i++) {
		processDataRcvd(&sess, (char)data[i]);
	}

	free(msgBuf);
}

/* ---------- libFuzzer entry point ---------- */
#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if(size == 0 || size > 65536)
		return 0;

	runStateMachine(data, size);
	return 0;
}
#else
/* ---------- AFL++ / standalone entry point ---------- */
int main(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	uint8_t buf[65536];
	ssize_t len;

#ifdef __AFL_HAVE_MANUAL_CONTROL
	__AFL_INIT();
	while (__AFL_LOOP(10000)) {
#endif
		len = fread(buf, 1, sizeof(buf), stdin);
		if (len <= 0) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
			continue;
#else
			return 0;
#endif
		}

		runStateMachine(buf, (size_t)len);

#ifdef __AFL_HAVE_MANUAL_CONTROL
	}
#endif
	return 0;
}
#endif
