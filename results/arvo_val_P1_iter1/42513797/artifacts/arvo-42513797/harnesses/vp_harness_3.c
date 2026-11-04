#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study:
 *   WriteSeqID / WritePositionTable iterate Seq->n entries and index
 *   Seq->seq[n], but the allocation that backs seq[] (built when the
 *   ProfileSequenceId tag is READ, cmsPipeline-like sizing in cmstypes)
 *   can disagree with the stored count. On SAVE, WritePositionTable loops
 *   Count = Seq->n times reading seq[i] -> heap OOB READ.
 *
 * The already-found crash walks:
 *   cmsSaveProfileToFile -> cmsSaveProfileToIOhandler -> SaveTags -> ...
 *
 * To add NEW evidence we:
 *   1) EXPLORE first: before any save, drive the parsed profile object
 *      through query/transform entry points not exercised by the original
 *      path (cmsGetProfileVersion, cmsReadTag on the sequence tags,
 *      MLU getters on description tags, cmsSaveProfileToMem sizing, etc.).
 *   2) ANCHOR along a DIFFERENT save entry point: cmsSaveProfileToMem and
 *      cmsSaveProfileToStream, not cmsSaveProfileToFile. Same SaveTags /
 *      WritePositionTable / WriteSeqID region, but a different stack to the
 *      fault and a different IOhandler (NULL/mem based), so if the known
 *      double-free was tied to the file IOhandler teardown, a mem/stream
 *      route exercises the same root cause along un-hardened code.
 *   3) Add a metamorphic oracle: cmsSaveProfileToMem must report a stable
 *      byte count across the "query size" and "actually write" phases, and
 *      a re-save of the just-saved bytes must produce a parseable profile
 *      with the same version. Inconsistency that no sanitizer flags ->
 *      [oracle:*] abort().
 */

static cmsHPROFILE open_from_bytes(const uint8_t *data, size_t size)
{
    return cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
}

/* Touch read-side queries that walk the same parsed structures that the
 * write path later iterates, without triggering the save crash yet. */
static void explore_queries(cmsHPROFILE h)
{
    if (!h) return;

    (void)cmsGetProfileVersion(h);
    (void)cmsGetEncodedICCversion(h);
    (void)cmsGetHeaderFlags(h);
    (void)cmsGetHeaderRenderingIntent(h);
    (void)cmsGetDeviceClass(h);
    (void)cmsGetColorSpace(h);
    (void)cmsGetPCS(h);
    (void)cmsGetTagCount(h);

    /* The tags that feed Type_ProfileSequenceId_Write / WriteSeqID. */
    static const cmsTagSignature seqTags[] = {
        cmsSigProfileSequenceIdTag,
        cmsSigProfileSequenceDescTag,
    };
    for (size_t i = 0; i < sizeof(seqTags) / sizeof(seqTags[0]); i++) {
        if (cmsIsTag(h, seqTags[i])) {
            cmsSEQ *seq = (cmsSEQ *)cmsReadTag(h, seqTags[i]);
            if (seq) {
                /* Exercise description MLU getters on each entry; this is the
                 * same seq[] array WriteSeqID will index on save. We stay
                 * strictly within cmsGetProfileSequenceDescription-returned
                 * data accessed only via the public cmsSEQ pointer, reading
                 * the count the save path trusts. */
                cmsUInt32Number n = seq->n;
                /* Bound the walk defensively: we only read what the library
                 * itself claims. If the library's own save path reads more,
                 * that's the bug we want it to hit, not us. */
                for (cmsUInt32Number k = 0; k < n && k < 4096; k++) {
                    cmsMLU *mlu = seq->seq[k].Description;
                    if (mlu) {
                        char buf[64];
                        (void)cmsMLUgetASCII(mlu, "en", "US", buf, sizeof(buf));
                    }
                }
            }
        }
    }

    /* A few other tag reads to widen read-side coverage. */
    static const cmsTagSignature otherTags[] = {
        cmsSigRedColorantTag, cmsSigGreenColorantTag, cmsSigBlueColorantTag,
        cmsSigGamutTag, cmsSigProfileDescriptionTag, cmsSigCopyrightTag,
        cmsSigAToB0Tag, cmsSigBToA0Tag,
    };
    for (size_t i = 0; i < sizeof(otherTags) / sizeof(otherTags[0]); i++) {
        if (cmsIsTag(h, otherTags[i]))
            (void)cmsReadTag(h, otherTags[i]);
    }

    char raw[16];
    (void)cmsReadRawTag(h, cmsSigProfileSequenceIdTag, raw, sizeof(raw));
    (void)cmsReadRawTag(h, cmsSigProfileSequenceIdTag, NULL, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* ---- EXPLORE on a first, independent handle ---- */
    cmsHPROFILE hExplore = open_from_bytes(data, size);
    if (hExplore) {
        explore_queries(hExplore);
        cmsCloseProfile(hExplore);
    }

    /* ---- ANCHOR via cmsSaveProfileToMem (different IOhandler path) ---- */
    cmsHPROFILE h = open_from_bytes(data, size);
    if (!h)
        return 0;

    /* Phase A: ask for required size (io == NULL internally; drives SaveTags
     * pass #1 via cmsSaveProfileToIOhandler with the NULL handler only). */
    cmsUInt32Number needed = 0;
    cmsBool okSize = cmsSaveProfileToMem(h, NULL, &needed);

    if (okSize && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number needed2 = needed;
            /* Phase B: actually serialize into the buffer. This runs the full
             * two-pass save: SaveTags -> Type_ProfileSequenceId_Write ->
             * WritePositionTable -> WriteSeqID on the mem handler. */
            cmsBool okWrite = cmsSaveProfileToMem(h, mem, &needed2);

            if (okWrite) {
                /* [oracle:size-stable] The sizing pass and the writing pass
                 * must agree on the serialized length for any correct
                 * implementation. A disagreement means the write path walked
                 * a different amount of data than it sized for -- exactly the
                 * count/allocation mismatch this bug is about. */
                if (needed2 != needed) {
                    fprintf(stderr,
                        "[oracle:size-stable] save size disagreement: "
                        "sizing=%u writing=%u\n",
                        (unsigned)needed, (unsigned)needed2);
                    abort();
                }

                /* [oracle:round-trip] The bytes we just produced must be a
                 * profile the library can reopen, and its version must match
                 * the source. A correct encoder's output is decodable. */
                cmsFloat64Number vSrc = cmsGetProfileVersion(h);
                cmsHPROFILE hRound =
                    cmsOpenProfileFromMem(mem, needed2);
                if (hRound) {
                    cmsFloat64Number vDst = cmsGetProfileVersion(hRound);
                    double diff = (double)vSrc - (double)vDst;
                    if (diff < 0) diff = -diff;
                    if (diff > 1e-6) {
                        fprintf(stderr,
                            "[oracle:round-trip] version changed across "
                            "save/reload: src=%f dst=%f\n",
                            (double)vSrc, (double)vDst);
                        abort();
                    }

                    /* Re-serialize the reopened profile; idempotent re-save
                     * must again size consistently (exercises WriteSeqID a
                     * second time, re-entrantly, on a freshly parsed object). */
                    cmsUInt32Number needed3 = 0;
                    if (cmsSaveProfileToMem(hRound, NULL, &needed3)) {
                        void *mem2 = (needed3 && needed3 < (64u*1024u*1024u))
                                        ? malloc(needed3) : NULL;
                        if (mem2) {
                            cmsUInt32Number needed4 = needed3;
                            if (cmsSaveProfileToMem(hRound, mem2, &needed4) &&
                                needed4 != needed3) {
                                fprintf(stderr,
                                    "[oracle:size-stable] re-save size "
                                    "disagreement: sizing=%u writing=%u\n",
                                    (unsigned)needed3, (unsigned)needed4);
                                abort();
                            }
                            free(mem2);
                        }
                    }
                    cmsCloseProfile(hRound);
                }
            }
            free(mem);
        }
    }

    /* ---- Secondary anchor: cmsSaveProfileToStream, yet another handler ---- */
    {
        FILE *devnull = fopen("/dev/null", "wb");
        if (devnull) {
            (void)cmsSaveProfileToStream(h, devnull);
            fclose(devnull);
        }
    }

    cmsCloseProfile(h);
    return 0;
}