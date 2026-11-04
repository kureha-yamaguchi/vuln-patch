#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H5: Type_LUT8_Read route.
 *
 * Anchor: feed (data,size) to cmsOpenProfileFromMem EXACTLY as the reference
 * harness feeds its ICC bytes to the library (raw buffer, no prefix, no
 * re-encode). The recorded PoC remains a valid seed.
 *
 * New route (not walked by the accepted set):
 *   - cmsSaveProfileToStream(hProfile, FILE*) as the save entry point
 *     (accepted set used cmsSaveProfileToFile / cmsSaveProfileToMem /
 *      cmsSaveProfileToStream... so additionally we add a metamorphic
 *      round-trip oracle on cmsSaveProfileToMem sizing, which no sanitizer
 *      performs).
 *
 * Distinct finding mechanism (3): oracle check on the two-pass save in
 * cmsSaveProfileToMem. Pass#1 computes BytesNeeded; the actual write of
 * BytesNeeded bytes must fit. If the second call with a real buffer reports
 * fewer/more bytes than it just promised, the trusted-count writers
 * (WritePositionTable / WriteSeqID) disagreed between passes -- a symptom of
 * the exact count-vs-array mismatch at the root of this bug that need not
 * crash ASan.
 *
 * We also scaffold an explicit lut8Type-flavored container from the fuzz
 * bytes so mutation starts inside the LUT8 read dialect, letting the read
 * path allocate/populate pipeline structures from file-controlled counts.
 */

static void EnsureInit(void) {
    static int done = 0;
    if (!done) {
        done = 1;
        /* lcms2 self-initialises; nothing required. */
    }
}

/* Write a big-endian 32-bit value into a buffer. */
static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/*
 * Build a minimal ICC profile whose single tag is a lut8Type (mft1) body with
 * file-controlled input/output channel counts and CLUT grid points, but a
 * short body. The fuzzer owns these counts via the leading bytes so the
 * Type_LUT8_Read allocation path is driven with values that may violate the
 * tag-size-vs-count assumption.
 *
 * Returns a malloc'd buffer (caller frees) and sets *out_len, or NULL.
 */
static uint8_t *BuildLut8Profile(const uint8_t *data, size_t size, size_t *out_len) {
    /* Need a few control bytes. */
    if (size < 8) return NULL;

    uint8_t inCh   = data[0];
    uint8_t outCh  = data[1];
    uint8_t clut   = data[2];
    /* Remaining fuzz bytes become the LUT body payload. */
    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    /* lut8 fixed header after type+reserved is:
       1 byte input chans, 1 byte output chans, 1 byte clut grid points,
       1 byte padding, 9*4 bytes e-matrix = 36 bytes.
       Then input tables, clut, output tables (all file-sized). */
    size_t body_min = 8 /* type sig + reserved */ + 4 /* chans+clut+pad */ + 36;
    size_t body_len = body_min + payload_len;

    size_t header = 128;
    size_t tag_count_field = 4;
    size_t tag_entry = 12;          /* sig, offset, size */
    size_t tag_dir = tag_count_field + tag_entry;
    size_t tag_off = header + tag_dir;
    size_t total = tag_off + body_len;

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return NULL;

    /* ---- ICC header (128 bytes) ---- */
    be32(buf + 0, (uint32_t)total);        /* profile size */
    /* preferred CMM, version */
    be32(buf + 8, 0x04300000);             /* version 4.3 */
    memcpy(buf + 12, "spac", 4);           /* device class (arbitrary) */
    memcpy(buf + 16, "RGB ", 4);           /* color space */
    memcpy(buf + 20, "XYZ ", 4);           /* PCS */
    memcpy(buf + 36, "acsp", 4);           /* signature 'acsp' */

    /* ---- Tag table ---- */
    be32(buf + header, 1);                  /* tag count = 1 */
    /* Use AToB0Tag which maps to lut8/lut16/lutAtoB handlers. */
    memcpy(buf + header + 4, "A2B0", 4);    /* cmsSigAToB0Tag */
    be32(buf + header + 8, (uint32_t)tag_off);
    be32(buf + header + 12, (uint32_t)body_len);

    /* ---- lut8 tag body ---- */
    uint8_t *b = buf + tag_off;
    memcpy(b + 0, "mft1", 4);               /* lut8Type signature */
    /* reserved 4 bytes already zero */
    b[8]  = inCh;                            /* input channels (fuzzed) */
    b[9]  = outCh;                           /* output channels (fuzzed) */
    b[10] = clut;                           /* CLUT grid points (fuzzed) */
    b[11] = 0;                               /* padding */
    /* 9 identity-ish matrix entries left as zero (b[12..47]) */

    /* Splice remaining fuzz bytes as the variable-length table region. */
    if (payload_len > 0) {
        memcpy(b + body_min, payload, payload_len);
    }

    *out_len = total;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    EnsureInit();

    if (size == 0)
        return 0;

    /* ----------------------------------------------------------------
     * (A) ANCHOR: feed the raw bytes to cmsOpenProfileFromMem exactly
     *     as the reference harness feeds ICC bytes to the library. The
     *     recorded PoC flows here unchanged and will reach the known
     *     crash site via the save below.
     * ---------------------------------------------------------------- */
    cmsHPROFILE hAnchor = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (hAnchor) {
        /* NEW ROUTE: drive the save through cmsSaveProfileToStream with a
         * tmpfile() stream (the accepted set reached SaveTags via file/mem).
         * This is a distinct public entry path into
         * cmsSaveProfileToIOhandler -> SaveTags. */
        FILE *fp = tmpfile();
        if (fp) {
            cmsSaveProfileToStream(hAnchor, fp);
            fclose(fp);
        }

        /* Metamorphic / oracle: two-pass memory save must be self-consistent.
         * Pass 1 sizes, pass 2 writes exactly that many bytes. If the writer
         * trusts a stale count that differs between passes the promised and
         * produced sizes diverge -- flag it even if ASan stays quiet. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hAnchor, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number second = needed;
                if (cmsSaveProfileToMem(hAnchor, mem, &second)) {
                    if (second != needed) {
                        fprintf(stderr,
                            "[oracle:save-size-mismatch] pass1=%u pass2=%u\n",
                            (unsigned)needed, (unsigned)second);
                        abort();
                    }
                }
                free(mem);
            }
        }

        cmsCloseProfile(hAnchor);
    }

    /* ----------------------------------------------------------------
     * (B) EXPLORE H5: construct a lut8Type (mft1) container whose
     *     channel/CLUT counts are carved directly from the fuzz bytes,
     *     unclamped, then open+save it. This drives Type_LUT8_Read with
     *     file-controlled counts against a short body -- the read-side
     *     sibling of the trusted-count overflow.
     * ---------------------------------------------------------------- */
    {
        size_t plen = 0;
        uint8_t *prof = BuildLut8Profile(data, size, &plen);
        if (prof) {
            cmsHPROFILE hLut = cmsOpenProfileFromMem(prof, (cmsUInt32Number)plen);
            if (hLut) {
                /* Force the read-side structures to be built and then
                 * round-tripped through the trusted-count writers. */
                cmsReadTag(hLut, cmsSigAToB0Tag);

                FILE *fp2 = tmpfile();
                if (fp2) {
                    cmsSaveProfileToStream(hLut, fp2);
                    fclose(fp2);
                }

                cmsCloseProfile(hLut);
            }
            free(prof);
        }
    }

    return 0;
}