#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study:
 *   Type_ProfileSequenceId_Write -> WritePositionTable(Count = Seq->n) iterates
 *   Count entries and dereferences Seq->seq[n] for n in [0, Seq->n). The crash
 *   (heap-buffer-overflow READ) happens because Seq->n (the declared table count)
 *   can exceed the number of entries actually allocated in Seq->seq[], so the
 *   write pass reads past the allocation.
 *
 * The already-found crash uses cmsSaveProfileToFile along the exact PoC path.
 * This harness instead:
 *   (1) EXPLORES before the anchor: drives the same parsed profile through a set
 *       of public query/serialization entry points NOT exercised by the original
 *       target (cmsSaveProfileToMem, cmsSaveProfileToStream, version/tag queries).
 *   (2) Routes the save path through cmsSaveProfileToMem (a DIFFERENT entry into
 *       cmsSaveProfileToIOhandler / SaveTags / WritePositionTable than
 *       cmsSaveProfileToFile), so if a fix only hardened the file path the
 *       sibling bug surfaces here with a different stack-to-fault.
 *   (3) Adds a metamorphic oracle on cmsSaveProfileToMem: the two-call
 *       size-then-fill contract must be self-consistent, i.e. querying the
 *       required size, then serializing into exactly that buffer, must succeed
 *       and must not report a different need. A mismatch is a correctness bug no
 *       sanitizer flags.
 */

static void explore_queries(cmsHPROFILE h) {
    if (!h) return;

    /* Benign queries that parse/touch tags along different paths. */
    (void) cmsGetProfileVersion(h);
    (void) cmsGetEncodedICCversion(h);
    (void) cmsGetHeaderRenderingIntent(h);
    (void) cmsGetHeaderFlags(h);
    (void) cmsGetColorSpace(h);
    (void) cmsGetPCS(h);
    (void) cmsGetDeviceClass(h);
    (void) cmsGetTagCount(h);

    cmsUInt32Number n = cmsGetTagCount(h);
    if (n > 64) n = 64;
    for (cmsUInt32Number i = 0; i < n; i++) {
        cmsTagSignature sig = cmsGetTagSignature(h, i);
        if (sig == (cmsTagSignature) 0) continue;
        /* Force the tag object to materialize (cooked read). This populates
         * structures like cmsSEQ that the write pass later walks. */
        (void) cmsReadTag(h, sig);
        /* Also read it raw to drive the raw path. */
        (void) cmsReadRawTag(h, sig, NULL, 0);
    }

    /* Directly poke the sequence tags that feed Type_ProfileSequenceId_Write. */
    (void) cmsReadTag(h, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(h, cmsSigProfileSequenceDescTag);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping: the raw buffer IS the
     * ICC profile. Use the in-memory opener so the PoC seed remains valid. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number) size);
    if (!hProfile)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR: new coverage on the parsed object ---- */
    explore_queries(hProfile);

    /* ---- ANCHOR via a DIFFERENT entry: cmsSaveProfileToMem ----
     * This reaches cmsSaveProfileToIOhandler -> SaveTags -> WritePositionTable
     * -> WriteSeqID without going through cmsSaveProfileToFile, giving a distinct
     * stack-to-fault for the same root cause. */
    cmsUInt32Number needed = 0;
    cmsBool okSize = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okSize && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number needed2 = needed;
            cmsBool okFill = cmsSaveProfileToMem(hProfile, buf, &needed2);

            /* ---- METAMORPHIC ORACLE ----
             * A correct implementation's two-pass size/serialize contract must be
             * self-consistent: if the size query succeeded with 'needed', then
             * serializing into a buffer of exactly 'needed' bytes must succeed and
             * must not demand a different size. Divergence indicates the write
             * pass and the sizing pass disagree about how many entries/bytes a tag
             * occupies -- the same class of defect (count vs. actual contents)
             * that underlies the overflow. */
            if (!okFill) {
                fprintf(stderr,
                    "[oracle:save_mem_fill_fail] size-pass accepted %u bytes but "
                    "fill-pass failed into an exactly-sized buffer\n", needed);
                abort();
            }
            if (needed2 != needed) {
                fprintf(stderr,
                    "[oracle:save_mem_size_mismatch] size-pass said %u bytes, "
                    "fill-pass reported %u bytes\n", needed, needed2);
                abort();
            }

            /* Round-trip: the serialized blob must itself re-open. */
            cmsHPROFILE hRound = cmsOpenProfileFromMem(buf, needed);
            if (hRound) {
                /* Light touch so the re-opened profile is actually parsed. */
                (void) cmsGetTagCount(hRound);
                cmsCloseProfile(hRound);
            }

            free(buf);
        }
    }

    /* Also drive the stream entry point (yet another route into the save path)
     * using a throwaway temp file-backed FILE*, exercising code the generic
     * target never reaches. */
    {
        char filename[256];
        snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.stream.icc", (int) getpid());
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            (void) cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            unlink(filename);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}