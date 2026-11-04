#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include "lcms2.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Root cause under study:
 *   Type_ProfileSequenceId_Write / WritePositionTable / WriteSeqID trust that
 *   Seq->n (the count field used to size the directory table) actually matches
 *   the number of allocated Seq->seq[] entries. When a crafted profile is
 *   parsed into an in-memory cmsSEQ whose declared count exceeds the number of
 *   real sequence entries, the write-back loop reads Seq->seq[n] past the end.
 *
 * Earlier harness in this set re-found the same fault via cmsSaveProfileToFile.
 * Here we:
 *   - EXPLORE BEFORE ANCHOR: query/transform the parsed profile through a set
 *     of public entry points not driven by the reference harness, warming up
 *     tag reads, MLU extraction, version queries, etc.
 *   - ANCHOR differently: drive the SAME input shape into the write region via
 *     cmsSaveProfileToMem and cmsSaveProfileToStream rather than
 *     cmsSaveProfileToFile, so the stack into SaveTags / WritePositionTable
 *     differs from the already-found path.
 *   - add a tagged metamorphic oracle: round-trip determinism. Saving the same
 *     unmodified profile to memory twice must yield byte-identical output. Any
 *     divergence (uninitialised bytes, OOB-dependent content) is a defect no
 *     sanitizer necessarily reports.
 */

static uint8_t *save_to_mem(cmsHPROFILE h, cmsUInt32Number *outLen) {
    cmsUInt32Number needed = 0;
    *outLen = 0;
    if (!cmsSaveProfileToMem(h, NULL, &needed)) return NULL;
    if (needed == 0 || needed > (64u * 1024u * 1024u)) return NULL;
    uint8_t *buf = (uint8_t *)malloc(needed);
    if (!buf) return NULL;
    cmsUInt32Number got = needed;
    if (!cmsSaveProfileToMem(h, buf, &got)) {
        free(buf);
        return NULL;
    }
    *outLen = got;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open profile from memory directly (same bytes-to-API mapping as the
     * reference harness treats the file contents, no re-encoding). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR: public queries / transforms ---- */

    /* Version + context queries. */
    (void)cmsGetProfileVersion(hProfile);
    (void)cmsGetProfileContextID(hProfile);
    (void)cmsGetHeaderRenderingIntent(hProfile);
    (void)cmsGetColorSpace(hProfile);
    (void)cmsGetPCS(hProfile);
    (void)cmsGetDeviceClass(hProfile);

    /* Walk every tag present; read raw + cooked, exercise MLU extraction when
     * the tag resolves to an MLU, and poke the sequence tag that drives the
     * write path under study. */
    cmsUInt32Number tagCount = cmsGetTagCount(hProfile);
    if (tagCount > 4096) tagCount = 4096; /* guard pathological counts */
    for (cmsUInt32Number i = 0; i < tagCount; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
        if (sig == (cmsTagSignature)0) continue;

        char rawbuf[64];
        (void)cmsReadRawTag(hProfile, sig, NULL, 0);
        (void)cmsReadRawTag(hProfile, sig, rawbuf, sizeof(rawbuf));

        void *p = cmsReadTag(hProfile, sig);
        if (p) {
            /* If the tag is an MLU, extract ASCII/wide to exercise the same
             * description machinery WriteSeqID -> SaveDescription relies on. */
            char ascii[128];
            (void)cmsMLUgetASCII((const cmsMLU *)p, "en", "US",
                                 ascii, sizeof(ascii));
        }
    }

    /* Explicitly touch the profile-sequence tags, so their in-memory cmsSEQ is
     * materialised before we drive the write path. */
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* ---- ANCHOR via a DIFFERENT entry point: cmsSaveProfileToMem ----
     * This reaches cmsSaveProfileToIOhandler -> SaveTags -> ... ->
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID along a
     * NULL/MEM iohandler path, distinct from the file path already walked. */
    cmsUInt32Number len1 = 0, len2 = 0;
    uint8_t *m1 = save_to_mem(hProfile, &len1);
    uint8_t *m2 = save_to_mem(hProfile, &len2);

    /* ---- Metamorphic oracle: deterministic serialization ----
     * Saving the same unmodified profile twice must produce identical bytes.
     * A size or content mismatch indicates nondeterministic / OOB-influenced
     * output from the write region. */
    if (m1 && m2) {
        if (len1 != len2) {
            fprintf(stderr,
                "[oracle:save_mem_len] repeated SaveProfileToMem length differs: "
                "%u vs %u\n", (unsigned)len1, (unsigned)len2);
            free(m1); free(m2);
            cmsCloseProfile(hProfile);
            abort();
        }
        if (memcmp(m1, m2, len1) != 0) {
            fprintf(stderr,
                "[oracle:save_mem_bytes] repeated SaveProfileToMem content differs "
                "at equal length %u\n", (unsigned)len1);
            free(m1); free(m2);
            cmsCloseProfile(hProfile);
            abort();
        }
    }

    free(m1);
    free(m2);

    /* ---- Secondary anchor: cmsSaveProfileToStream ----
     * Another distinct route into cmsSaveProfileToIOhandler, via a FILE* stream
     * backed by /dev/null, giving yet another stack into the write region. */
    FILE *devnull = fopen("/dev/null", "wb");
    if (devnull) {
        (void)cmsSaveProfileToStream(hProfile, devnull);
        fclose(devnull);
    }

    cmsCloseProfile(hProfile);
    return 0;
}