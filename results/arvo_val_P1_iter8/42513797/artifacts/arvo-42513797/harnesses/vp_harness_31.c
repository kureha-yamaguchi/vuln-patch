#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H6 route: drive the PoC bytes through cmsOpenProfileFromMem, then
 * re-serialize via cmsSaveProfileToMem. SaveTags calls each tag's
 * WritePtr with TagDescriptor->ElemCount, trusting the declared element
 * count against the parsed tag data. A ProfileSequenceId (or any tag)
 * whose stored count diverges from its allocated array overruns.
 *
 * The reference harness maps the whole (data,size) buffer directly into
 * an ICC profile (no length prefix / re-encode). We keep that mapping:
 * the same bytes are parsed as a profile, then saved to memory — a
 * public save path (cmsSaveProfileToMem) that no accepted harness that
 * reaches SaveTags uses as its primary anchor, driving SaveTags on the
 * in-memory save route.
 */

static void quiet_log(cmsContext ctx, cmsUInt32Number code, const char* text)
{
    (void)ctx; (void)code; (void)text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(quiet_log);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Parse the raw bytes as an ICC profile exactly as the reference
     * harness does: the whole buffer is the profile, no prefix. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the version so the save path's cmsGetProfileVersion branch
     * exercises the parsed header. */
    (void)cmsGetProfileVersion(hProfile);

    /* First query the size needed; cmsSaveProfileToMem with NULL buffer
     * runs SaveTags pass #1 (compute offsets) — this already drives
     * WritePtr for every tag, including ProfileSequenceId's
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {

        /* Cap to avoid pathological huge allocations; the overrun of
         * interest happens during the write pass regardless of final
         * size, so a bounded buffer still exercises the same path. */
        if (bytesNeeded <= (64u * 1024u * 1024u)) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number avail = bytesNeeded;
                /* Second call writes into the buffer: SaveTags pass #2,
                 * re-serializing every tag through its WritePtr handler
                 * against TagDescriptor->ElemCount. */
                cmsSaveProfileToMem(hProfile, mem, &avail);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}