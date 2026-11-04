#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's logging so we stay fast and quiet. */
static void QuietLog(cmsContext ctx, cmsUInt32Number code, const char* text) {
    (void)ctx; (void)code; (void)text;
}

static int initialised = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!initialised) {
        cmsSetLogErrorHandler(QuietLog);
        initialised = 1;
    }

    /* ---- ANCHOR ----
     * Feed the raw PoC bytes to the open API exactly as the reference
     * harness does (no prefix consumed, no re-encoding). This parses the
     * ProfileSequenceId / LUT8 tags that establish Seq->n and the
     * seq[] / Description state later re-serialised on save.
     */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a few tags so any lazy-read paths materialise structures
     * (including the ProfileSequenceId tag whose Description MLU may be
     * missing/corrupt while the count is nominally valid). Reading does
     * not consume ownership. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);          /* lut8 path */

    /* ---- EXPLORE: new route into the save region ----
     * Use the in-memory save entry point (cmsSaveProfileToMem) rather than
     * the file path used by the reference harness. This reaches
     * cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write
     * -> WritePositionTable -> WriteSeqID -> SaveDescription (H5) without
     * touching the filesystem, and without the stream-ownership misuse.
     *
     * Two-phase: first query the required size, then actually serialize.
     * This drives the full re-serialization of the parsed tag state.
     */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
        void *buf = malloc(needed);
        if (buf) {
            /* Real work along the save route: this re-serializes the
             * ProfileSequenceId tag, indexing Seq->seq[n] and dereferencing
             * seq[n].Description (SaveDescription), the H5 site. */
            cmsSaveProfileToMem(hProfile, buf, &needed);
            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}