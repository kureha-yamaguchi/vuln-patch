#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root-cause probe for the WriteSeqID / WritePositionTable heap-buffer-overflow.
 *
 * Observed crash: Type_LUT8_Read (or any reader) allocates a cmsSEQ-like object
 * whose declared count (Seq->n) does NOT match the number of actually-allocated
 * seq[] entries. On the write-back path SaveTags -> Type_ProfileSequenceId_Write
 * -> WritePositionTable loops i in [0, Seq->n) and WriteSeqID reads Seq->seq[i],
 * dereferencing past the allocated array -> READ overflow.
 *
 * The root cause is a COUNT/ARRAY-SIZE DISAGREEMENT that survives a parse and is
 * replayed on save. The known double-free is a *different* manifestation reached
 * through cmsSaveProfileToFile. To add new evidence we:
 *   - EXPLORE first: before any save, query the parsed profile through a number
 *     of public read/introspection entry points that walk the same tag objects
 *     (cmsGetTagCount, cmsReadTag on the sequence tags, cmsMLU getters, version
 *     queries). This exercises the parsed state the write path trusts, and may
 *     surface a sibling fault at a DIFFERENT innermost frame.
 *   - Then route the SAME input shape through DIFFERENT save entry points than
 *     the reference harness: cmsSaveProfileToMem (two-call size query + write)
 *     and cmsSaveProfileToStream — different stacks into SaveTags than
 *     cmsSaveProfileToFile.
 *   - METAMORPHIC/ORACLE: the two-pass save (cmsSaveProfileToMem with NULL to
 *     size, then with a buffer) must agree with cmsSaveProfileToIOhandler's
 *     reported UsedSpace. If the "measure" pass and the "write" pass disagree on
 *     byte count for an accepted profile, a correct implementation is violated
 *     regardless of whether any sanitizer fires. We report that as [oracle:...].
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.icc", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    /* Same bytes-to-API mapping as the reference harness: parse from file. */
    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* ---- EXPLORE BEFORE ANCHOR: walk the parsed tag objects via public API. */
    cmsUInt32Number tagCount = cmsGetTagCount(hProfile);

    /* Query version (same helper the save path uses to decide types). */
    (void) cmsGetProfileVersion(hProfile);

    /* Touch the profile-sequence tags the vulnerable write path serialises,
       plus a spread of others, so the parsed objects get fully materialised
       on the read side before we ever save. */
    const cmsTagSignature probeTags[] = {
        cmsSigProfileSequenceIdTag,
        cmsSigProfileSequenceDescTag,
        cmsSigAToB0Tag,
        cmsSigBToA0Tag,
        cmsSigGamutTag,
        cmsSigRedColorantTag,
        cmsSigGreenColorantTag,
        cmsSigBlueColorantTag,
        cmsSigProfileDescriptionTag,
        cmsSigCopyrightTag
    };
    for (unsigned t = 0; t < sizeof(probeTags) / sizeof(probeTags[0]); t++) {
        void *obj = cmsReadTag(hProfile, probeTags[t]);
        if (obj && probeTags[t] == cmsSigProfileDescriptionTag) {
            /* Drive the MLU getters that SaveDescription/Type_MLU_Write rely on
               for the same objects — a different read-side path over the data. */
            char ascii[64];
            cmsMLUgetASCII((const cmsMLU *)obj, "en", "US",
                           ascii, (cmsUInt32Number)sizeof(ascii));
        }
    }

    /* Iterate tag slots by index too, exercising the per-index machinery. */
    for (cmsUInt32Number i = 0; i < tagCount && i < 256; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
        if (sig != (cmsTagSignature)0) {
            char raw[16];
            cmsReadRawTag(hProfile, sig, raw, (cmsUInt32Number)sizeof(raw));
            cmsReadRawTag(hProfile, sig, NULL, 0);
        }
    }

    /* ---- ANCHOR + SIBLING ROUTES: drive the same parsed state into the write
       path through entry points the reference harness does NOT use. */

    /* Route A: two-call cmsSaveProfileToMem. Pass #1 measures, pass #2 writes.
       Both run the full SaveTags -> Type_ProfileSequenceId_Write path, giving a
       different stack into WriteSeqID than cmsSaveProfileToFile. */
    cmsUInt32Number needed = 0;
    cmsBool okMeasure = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okMeasure && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number needed2 = needed;
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, mem, &needed2);

            /* [oracle:mem-size-mismatch] For any correct implementation, the
               measuring pass and the writing pass must agree on the serialised
               size of an accepted profile. A disagreement means the write path
               produced a different byte count than it promised — the exact class
               of count/size inconsistency behind the overflow, but caught even
               when it does not run off the end of a buffer. */
            if (okWrite && needed2 != needed) {
                fprintf(stderr,
                    "[oracle:mem-size-mismatch] measure=%u write=%u\n",
                    (unsigned)needed, (unsigned)needed2);
                abort();
            }
            free(mem);
        }
    }

    /* Route B: cmsSaveProfileToStream to an in-memory/temp stream — yet another
       distinct caller of cmsSaveProfileToIOhandler. */
    {
        char streamName[256];
        snprintf(streamName, sizeof(streamName),
                 "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *sp = fopen(streamName, "wb");
        if (sp) {
            cmsSaveProfileToStream(hProfile, sp);
            fclose(sp);
            unlink(streamName);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}