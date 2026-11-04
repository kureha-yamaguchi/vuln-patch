#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H5: Type_LUT8_Read route.
 *
 * Anchor: feed (data,size) verbatim to cmsOpenProfileFromMem, exactly as the
 * reference harness feeds the same bytes to cmsOpenProfileFromFile (no prefix
 * consumed, no re-encoding). The recorded PoC is a full ICC profile whose
 * lut8Type / sequence tags drive the read-time allocation and the later
 * write-time walk.
 *
 * Explore: after opening the in-memory profile, force the read path for the
 * LUT / sequence tag types (so the undersized pipeline/seq structures named in
 * the allocation stack are actually built from file-controlled counts), then
 * round-trip through cmsSaveProfileToMem -- a public write entry point the
 * crash's SaveTags/WriteSeqID chain hangs off of, but reached via the
 * memory-based save rather than the file-based save the reference harness uses.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size == 0)
        return 0;

    /* ANCHOR: same bytes-to-API mapping as the reference harness, but through
     * the in-memory open API so this route differs from the file-based ones. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Drive the read side for the tag types whose Read allocates the
     * structures (lut8/lut16/MPE pipelines, profile sequence) that the writer
     * later trusts the counts of. This is where Type_LUT8_Read / the sequence
     * reader populate undersized arrays from file-controlled grid/channel/n
     * fields -- the H5 root cause site. */
    static const cmsTagSignature readTags[] = {
        cmsSigAToB0Tag,
        cmsSigAToB1Tag,
        cmsSigAToB2Tag,
        cmsSigBToA0Tag,
        cmsSigBToA1Tag,
        cmsSigBToA2Tag,
        cmsSigProfileSequenceIdTag,
        cmsSigProfileSequenceDescTag,
        cmsSigNamedColor2Tag,
        cmsSigGamutTag,
        cmsSigPreview0Tag,
        cmsSigPreview1Tag,
        cmsSigPreview2Tag
    };

    size_t nTags = sizeof(readTags) / sizeof(readTags[0]);
    for (size_t i = 0; i < nTags; i++) {
        /* Reading cooks the on-disk tag into an in-memory structure via the
         * Type_*_Read handlers, including the cmsPipelineAlloc in
         * Type_LUT8_Read named in the allocation stack. Return value ignored:
         * we only need the read path to run. */
        (void)cmsReadTag(hProfile, readTags[i]);
    }

    /* Also exercise raw reads to touch the tag directory length/count fields
     * the way the reference harness does for its chosen tag. */
    {
        char tagBuffer[16];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
        cmsReadRawTag(hProfile, cmsSigAToB0Tag, NULL, 0);
    }

    /* EXPLORE: round-trip via the in-memory save entry point. This walks the
     * SaveTags -> LocalTypeHandler.WritePtr dispatch, which includes
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID and the
     * LUT writers, all of which trust the counts set during the reads above.
     * cmsSaveProfileToMem is a public write route not used for this input in
     * the reference harness. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsUInt32Number sz = bytesNeeded;
            if (cmsSaveProfileToMem(hProfile, mem, &sz)) {
                /* Metamorphic-ish sanity: re-open the serialized profile and
                 * save again; a correct round trip must either fail cleanly or
                 * produce a consistent re-serializable profile. We only
                 * dereference library-owned handles, never crash ourselves. */
                cmsHPROFILE h2 = cmsOpenProfileFromMem(mem, sz);
                if (h2) {
                    cmsUInt32Number need2 = 0;
                    cmsSaveProfileToMem(h2, NULL, &need2);
                    cmsCloseProfile(h2);
                }
            }
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}