#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H5: SaveDescription route.
 *
 * Anchor exactly on the reference harness's byte-to-API mapping:
 * feed (data, size) verbatim to cmsOpenProfileFromMem, then drive the
 * profile through the save path (cmsSaveProfileToMem) which reaches
 * SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
 * WriteSeqID -> SaveDescription.
 *
 * The reference harness used cmsOpenProfileFromFile; cmsOpenProfileFromMem
 * parses the identical byte stream the same way, so the recorded PoC remains
 * a valid seed. We use the in-memory save path (cmsSaveProfileToMem) so no
 * FILE* ownership issues arise, and add a route not taken by prior harnesses:
 * we touch the per-record Description MLU reachability by reading tags that
 * the save path will re-serialize.
 */

static void silent_log(cmsContext ContextID, cmsUInt32Number code, const char* text)
{
    (void)ContextID;
    (void)code;
    (void)text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(silent_log);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Keep the PoC byte-to-API mapping: whole buffer is the ICC profile. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* New route work before the anchored save call:
     * Force materialization of the ProfileSequenceId tag so that its
     * cmsSEQ structure (with its per-record Description MLU pointers) is
     * resident. This drives the read side that establishes Seq->n vs the
     * actual allocated seq[] array, the divergence that WriteSeqID /
     * SaveDescription later trust. */
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* Also touch some descriptive MLU tags so any shared MLU/description
     * handling is exercised along the way (route diversity, harmless). */
    (void)cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
    (void)cmsReadTag(hProfile, cmsSigDeviceMfgDescTag);

    /* Anchor: in-memory save path reaches SaveTags -> ... -> SaveDescription.
     * First query the needed size, then save into a buffer. Both calls run
     * SaveTags (pass #1 always runs regardless of the MemPtr argument). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed)) {
        if (needed > 0 && needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number got = needed;
                cmsSaveProfileToMem(hProfile, mem, &got);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}