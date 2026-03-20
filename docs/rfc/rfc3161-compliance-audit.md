---
rfc: 3161
title: Internet X.509 Public Key Infrastructure — Time-Stamp Protocol (TSP)
module: runtime/librsksi_read.c
status: N/A — OUT OF SCOPE
date: 2026-03-20
---

# RFC 3161 Compliance Audit — librsksi_read.c

## Summary
- **Status:** N/A — rsyslog does not implement RFC 3161 TSP
- **Total clauses checked:** 12
- **Compliant:** 0 | **Partial:** 0 | **Non-Compliant:** 0 | **N/A:** 12

## Critical Finding: rsyslog Does Not Implement RFC 3161 TSP

rsyslog uses **Guardtime KSI (Keyless Signature Infrastructure)**, which is a fundamentally different cryptographic timestamping architecture from RFC 3161 TSP:

- **RFC 3161 TSP**: PKI-based (X.509 certificates, CMS SignedData, TSA private keys, TimeStampToken, TSTInfo).
- **Guardtime KSI**: Hash-tree / blockchain-based with no private keys involved.

The identifier `SIGID_RFC3161` seen in `runtime/librsksi_read.c:750,805,2469` is a **format/container type identifier** used to label blocks that store a raw DER-encoded RFC 3161 `TimeStampToken` blob (type 0x0905 in the Guardtime TLV format). This means rsyslog can *store* and *relay* an RFC 3161 token blob (received from an external TSA) within its KSI signature file format.

**The DER blob is read and stored but NOT parsed or verified by rsyslog itself** — verification is delegated to the Guardtime KSI library.

## What rsyslog Actually Does Regarding Timestamping

1. Calls the KSI C library (external `<ksi/ksi.h>`) to create hash-tree-based signatures.
2. Stores those signatures in its own TLV-based file format (`.ksisig` files).
3. Supports TLV type `0x0905` which wraps a raw RFC 3161 DER `TimeStampToken` blob — treated as an opaque byte string.
4. The RFC 3161 token structure (TSTInfo, genTime, accuracy, policy, messageImprint, serialNumber, nonce) is **never parsed** by rsyslog code.

## What rsyslog Actually Stores (RFC 3161 Container)

From `librsksi_read.c:742–758`:
```c
static int rsksi_tlvDecodeSIG(tlvrecord_t *rec, uint16_t *strtidx, block_sig_t *bs) {
    CHKr(rsksi_tlvDecodeSUBREC(rec, strtidx, &subrec));
    if(!(subrec.tlvtype == 0x0905)) { r = RSGTE_INVLTYP; goto done; }
    bs->sig.der.len = subrec.tlvlen;
    bs->sigID = SIGID_RFC3161;
    bs->sig.der.data = malloc(bs->sig.der.len);
    memcpy(bs->sig.der.data, subrec.data, bs->sig.der.len);
```

This is opaque storage only. The DER content is never parsed, verified, or interpreted by rsyslog's own code.

## Clause-by-Clause Analysis

All RFC 3161 requirements — TSA obligations (§2.1), request format TimeStampReq (§2.4.1), response format TSTInfo (§2.4.2), transport protocol (§3) — are entirely N/A because:
- rsyslog is not a TSA
- rsyslog does not create TSP requests
- rsyslog does not parse or verify TSTInfo
- All TSP functionality is either absent or delegated to the external KSI library

## Correctness of Opaque Storage

If the intent is to audit correctness of how rsyslog handles the opaque RFC 3161 blob (i.e., does it correctly preserve the DER bytes):
- `librsksi_read.c:751–752`: `malloc(bs->sig.der.len)` + `memcpy(bs->sig.der.data, subrec.data, bs->sig.der.len)` — **correct** opaque storage. No structural validation of RFC 3161 token content is performed or attempted, which is appropriate for opaque relay/storage.

## Conclusion
RFC 3161 compliance is **not applicable** to rsyslog. rsyslog uses a completely different timestamping technology (Guardtime KSI) and only incidentally stores RFC 3161 `TimeStampToken` DER blobs as opaque data. All RFC 3161 structural requirements are either entirely absent (appropriate) or delegated to the external KSI library.
