#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's error handler so we don't spam / slow down. */
static void QuietLog(cmsContext ContextID, cmsUInt32Number ErrorCode,
                     const char *Text) {
    (void)ContextID;
    (void)ErrorCode;
    (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(QuietLog);
        inited = 1;
    }

    if (size < 128)
        return 0;

    /* Anchor: parse the fuzz bytes as an ICC profile exactly as the reference
       harness does (raw bytes, no re-encoding). Use the in-memory open path so
       no temp files are involved. The recorded PoC is a valid seed for this. */
    cmsHPROFILE hProfile =
        cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a few tags to make sure tag data is cooked/parsed so the save path
       re-serializes real in-memory structures (ProfileSequenceId / sequence
       descriptions / MLU / LUT-derived pipelines), where Seq->n can disagree
       with the allocated seq[] length -> WriteSeqID out-of-bounds in SaveTags. */
    (void)cmsGetProfileVersion(hProfile);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);

    /* NEW ROUTE: drive the parsed state through cmsSaveProfileToMem.
       This reaches cmsSaveProfileToIOhandler -> SaveTags -> the Write handlers
       (including Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID)
       without touching the filesystem and without the stream double-free problem. */

    /* First pass: query the required buffer size. The library owns nothing of
       ours here; it only computes BytesNeeded. */
    cmsUInt32Number BytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) && BytesNeeded > 0 &&
        BytesNeeded < (64u * 1024u * 1024u)) {

        void *Mem = malloc(BytesNeeded);
        if (Mem) {
            cmsUInt32Number OutSize = BytesNeeded;
            /* Second pass: actually serialize into our own buffer. This is the
               path that re-serializes the tags and re-runs SaveTags end to end. */
            cmsSaveProfileToMem(hProfile, Mem, &OutSize);

            /* Metamorphic / consistency oracle: a correct save must never report
               that it wrote more bytes than it told us it needed. A disagreement
               here points at the same count/length-mismatch family of bugs that
               WritePositionTable/SaveTags trust blindly. */
            if (OutSize > BytesNeeded) {
                fprintf(stderr,
                        "[oracle:savemem-size] reported need=%u but wrote=%u\n",
                        (unsigned)BytesNeeded, (unsigned)OutSize);
                abort();
            }

            free(Mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}