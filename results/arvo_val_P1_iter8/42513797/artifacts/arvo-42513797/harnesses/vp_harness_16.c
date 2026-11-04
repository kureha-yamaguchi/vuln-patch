#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H5 route: open the fuzzed ICC profile in memory, then re-serialize it
 * via cmsSaveProfileToMem (the in-memory save path, distinct from the
 * reference harness's file path). This drives the same SaveTags ->
 * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID ->
 * SaveDescription chain, where SaveDescription dereferences
 * Seq->seq[n].Description for an out-of-bounds / corrupt n. The PoC's
 * ProfileSequenceId tag with an inflated count reaches the same site.
 *
 * Byte-to-API mapping is kept identical to the reference harness: the
 * raw (data, size) bytes become the ICC profile, with no re-encoding and
 * no consumed prefix. We open from memory (preferred over temp files)
 * and never free/close buffers the library owns.
 */

static int initialized = 0;

static void quiet_handler(cmsContext ctx, cmsUInt32Number code, const char* text)
{
    (void)ctx; (void)code; (void)text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!initialized) {
        cmsSetLogErrorHandler(quiet_handler);
        initialized = 1;
    }

    /* Anchor: same bytes -> same parsed profile as the reference harness.
     * Use the in-memory open path so the whole input is the profile. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch tags so lazy-read structures (including ProfileSequenceId and
     * any MLU descriptions) are materialized before the save pass. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void)cmsGetProfileVersion(hProfile);

    /* New route into the region: cmsSaveProfileToMem (in-memory save path).
     * First query the needed size, then save into a fuzzer-owned buffer.
     * This exercises SaveTags -> Type_ProfileSequenceId_Write ->
     * WritePositionTable -> WriteSeqID -> SaveDescription without any
     * temp file, and without the FILE* ownership pitfall of the stream path. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded != 0) {
        /* Guard against absurd allocations from a corrupt profile. */
        if (bytesNeeded <= (cmsUInt32Number)(64u * 1024u * 1024u)) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number out = bytesNeeded;
                /* This actual serialization walks the ProfileSequenceId
                 * records and dereferences seq[n].Description. */
                cmsSaveProfileToMem(hProfile, mem, &out);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}