#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3 harness: Type_MPEcurve_Write route into the save/write region.
 *
 * Root cause: cmsReadTag may return a cached, type-confused object; SaveTags
 * then picks the writer from the requesting signature's descriptor and casts
 * the object to the wrong type, over-reading the allocation on save.
 *
 * This harness opens the input as an in-memory profile (same byte-to-API
 * mapping as the reference harness: raw bytes, no prefix, no re-encoding),
 * cooks the multiProcessElement / DToB* / AToB* dialect tags via cmsReadTag,
 * then drives the profile through the save path (cmsSaveProfileToMem). That
 * reaches SaveTags -> Type_MPEcurve_Write -> WritePositionTable, the other
 * caller of WritePositionTable named in the brief.
 *
 * Ownership rules obeyed:
 *   - cmsReadTag returns a profile-owned pointer; it is NEVER passed back to
 *     cmsWriteTag (that would free-then-dup and cause a harness-side UAF).
 *   - cmsSaveProfileToMem writes to a harness-owned buffer; nothing the
 *     library owns is freed here.
 */

static int g_inited = 0;

static void init_once(void)
{
    if (!g_inited) {
        g_inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    init_once();

    /* Same mapping as the reference harness: feed the raw bytes to the open
       API. Use the in-memory variant to keep it fast and avoid temp files. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook the multiProcessElement / DToB* / AToB* dialect tags, as well as
       the psid tag, so the in-memory TagPtrs[] become populated. These are
       the tags whose writers (Type_MPEcurve_Write, Type_ProfileSequenceId_Write)
       flow through WritePositionTable on save. We only READ here; we never
       hand the returned (profile-owned) pointer back to the library. */
    (void)cmsReadTag(hProfile, cmsSigDToB0Tag);
    (void)cmsReadTag(hProfile, cmsSigDToB1Tag);
    (void)cmsReadTag(hProfile, cmsSigDToB2Tag);
    (void)cmsReadTag(hProfile, cmsSigDToB3Tag);
    (void)cmsReadTag(hProfile, cmsSigBToD0Tag);
    (void)cmsReadTag(hProfile, cmsSigBToD1Tag);
    (void)cmsReadTag(hProfile, cmsSigBToD2Tag);
    (void)cmsReadTag(hProfile, cmsSigBToD3Tag);
    (void)cmsReadTag(hProfile, cmsSigAToB0Tag);
    (void)cmsReadTag(hProfile, cmsSigAToB1Tag);
    (void)cmsReadTag(hProfile, cmsSigAToB2Tag);
    (void)cmsReadTag(hProfile, cmsSigBToA0Tag);
    (void)cmsReadTag(hProfile, cmsSigBToA1Tag);
    (void)cmsReadTag(hProfile, cmsSigBToA2Tag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void)cmsReadTag(hProfile, cmsSigGamutTag);

    /* Drive the save/write region: this runs _cmsWriteHeader + SaveTags, which
       selects writers by signature and casts the cached (possibly type-confused
       or under-sized) objects, reaching Type_MPEcurve_Write / WritePositionTable.
       cmsSaveProfileToMem runs SaveTags twice (NULL handler then memory handler). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number n = needed;
            (void)cmsSaveProfileToMem(hProfile, mem, &n);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}