#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study:
 *   Type_ProfileSequenceId_Write / WritePositionTable / WriteSeqID assume
 *   Seq->n matches the number of entries actually allocated in Seq->seq[].
 *   WritePositionTable loops i in [0,Count) with Count==Seq->n, and
 *   WriteSeqID dereferences Seq->seq[n]. If a profile was read where the
 *   declared count exceeds the real backing array, the write path reads
 *   past the end of the allocation -> heap-buffer-overflow READ.
 *
 * The already-found crash walks: cmsOpenProfileFromFile + cmsSaveProfileToFile.
 * To add NEW evidence we:
 *   - EXPLORE first: open the same bytes from MEMORY (different entry point),
 *     query tags/version/context (drives cmsGetProfileVersion, tag descriptors,
 *     MLU readers), then
 *   - ANCHOR differently: round-trip through cmsSaveProfileToMem (two-pass,
 *     different stack to SaveTags/WritePositionTable than the File path) and
 *     cmsSaveProfileToStream, and
 *   - ORACLE: a save that reports success must produce the number of bytes it
 *     claimed it needs; the two-pass size computation vs the actual emitted
 *     size must agree. A mismatch (impossible for a correct implementation)
 *     fires [oracle:save_size_mismatch] where no sanitizer would.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open from memory -- a different entry point than the reference harness,
       exercising the same parsers on the same byte shape. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- EXPLORE: drive queries/readers before the anchoring save ---- */

    cmsContext ctx = cmsGetProfileContextID(hProfile);
    (void)ctx;

    cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    (void)ver;

    /* Touch a spread of tags so MLU / text / sequence readers run and the
       in-memory object is fully materialised before we try to re-serialise. */
    const cmsTagSignature tags[] = {
        cmsSigProfileSequenceIdTag,
        cmsSigProfileSequenceDescTag,
        cmsSigAToB0Tag,
        cmsSigBToA0Tag,
        cmsSigGamutTag,
        cmsSigRedColorantTag,
        cmsSigGreenColorantTag,
        cmsSigBlueColorantTag,
        cmsSigProfileDescriptionTag,
        cmsSigCopyrightTag,
        cmsSigDeviceMfgDescTag,
        cmsSigDeviceModelDescTag
    };
    const size_t ntags = sizeof(tags) / sizeof(tags[0]);

    for (size_t t = 0; t < ntags; t++) {
        if (cmsIsTag(hProfile, tags[t])) {
            void *p = cmsReadTag(hProfile, tags[t]);
            (void)p;
        }
    }

    /* Raw-read a couple of tags (different internal path than cmsReadTag). */
    {
        char buf[64];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, buf, sizeof(buf));
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
    }

    /* If an MLU-bearing description tag is present, pull text out of it so the
       MLU getters (cmsMLUgetASCII/Wide) run on fuzzer-controlled content. */
    {
        cmsMLU *mlu = (cmsMLU *) cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        if (mlu) {
            char asc[128];
            wchar_t wide[64];
            cmsMLUgetASCII(mlu, "en", "US", asc, sizeof(asc));
            cmsMLUgetWide(mlu, "en", "US", wide, (cmsUInt32Number)(sizeof(wide)));
        }
    }

    /* ---- ANCHOR: re-serialise via the memory/stream save paths ---- */

    /* Pass 1: ask only for the required size (two-pass writer runs fully;
       this reaches SaveTags -> Type_ProfileSequenceId_Write ->
       WritePositionTable -> WriteSeqID along the ToMem stack, which differs
       from the already-walked ToFile stack). */
    cmsUInt32Number needed = 0;
    cmsBool okSize = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okSize && needed > 0) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number actual = needed;
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, mem, &actual);

            if (okWrite) {
                /* ORACLE: a correct two-pass serialiser must emit exactly the
                   number of bytes its size-only pass reported. Any divergence
                   signals the writer disagreeing with itself about how much a
                   tag (e.g. the sequence-id position table) occupies -- the
                   very bookkeeping the crash region gets wrong. No sanitizer
                   checks this. */
                if (actual != needed) {
                    fprintf(stderr,
                        "[oracle:save_size_mismatch] size-pass=%u write-pass=%u\n",
                        (unsigned)needed, (unsigned)actual);
                    abort();
                }
            }
            free(mem);
        }
    }

    /* Also exercise the stream save path (yet another route-in to the same
       region) using a throwaway temporary file. */
    {
        char fn[256];
        sprintf(fn, "/tmp/libfuzzer_stream.%d.icc", getpid());
        FILE *fp = fopen(fn, "wb");
        if (fp) {
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            unlink(fn);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}