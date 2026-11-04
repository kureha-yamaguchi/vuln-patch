#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3: Type_MPEcurve_Write route.
 *
 * Root cause under study: cmsReadTag returns a cached cooked object without
 * verifying that the object's actual type matches a type supported by the
 * requesting signature. On save (SaveTags -> WritePositionTable -> element
 * writer), the writer casts the wrongly-typed / internally-inconsistent object
 * and reads past its allocation.
 *
 * This harness opens the input as an in-memory ICC profile, cooks the
 * multiProcessElement / DToB style tags (so their in-memory pipeline/stage
 * objects exist), and then drives the WRITE path by saving the profile to a
 * memory buffer. The save path runs SaveTags twice (NULL handler sizing pass,
 * then the memory handler), exercising Type_MPEcurve_Write / WritePositionTable
 * over counts carved from the (malformed) parsed objects.
 *
 * Route newness vs. the existing set:
 *   - new public entry point: cmsSaveProfileToStream (via tmpfile(), ownership
 *     correct: the library closes the FILE*, the harness does not).
 *   - drives the DToB*/multiProcessElement tags, reaching Type_MPEcurve_Write.
 *
 * Ownership rules obeyed:
 *   - cmsReadTag returns a profile-owned pointer; we NEVER pass it back to
 *     cmsWriteTag on the same profile (that caused the earlier UAF). We only
 *     read it to cook the tag, then let the save path serialise it.
 *   - cmsSaveProfileToStream's IO handler owns and closes the FILE*; we do not
 *     fclose() it ourselves.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the fuzz bytes directly as an in-memory profile. This keeps the
     * PoC's bytes-to-API mapping (raw ICC bytes -> profile), no re-encoding. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook the multiProcessElement / DToB* / AToB* tags so their in-memory
     * pipeline/stage objects are materialised. These are the objects whose
     * element counts Type_MPEcurve_Write / WritePositionTable will trust on
     * write. We only read them (profile-owned pointers); we do not hand them
     * back to cmsWriteTag. */
    cmsReadTag(hProfile, cmsSigDToB0Tag);
    cmsReadTag(hProfile, cmsSigDToB1Tag);
    cmsReadTag(hProfile, cmsSigDToB2Tag);
    cmsReadTag(hProfile, cmsSigDToB3Tag);
    cmsReadTag(hProfile, cmsSigBToD0Tag);
    cmsReadTag(hProfile, cmsSigBToD1Tag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigAToB1Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);

    /* Also cook the psid path (same container, cooperating with the aliasing
     * root cause) and the gamut tag the reference harness read. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* Route A: save to a memory buffer. This runs SaveTags twice (sizing pass
     * against the NULL handler, then the real memory handler), exercising the
     * write-path element writers over the cooked objects. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number got = needed;
                cmsSaveProfileToMem(hProfile, mem, &got);
                free(mem);
            }
        }
    }

    /* Route B: save to a FILE* stream via cmsSaveProfileToStream. This is a
     * public entry point not exercised by the existing set, and it reaches the
     * same SaveTags / WritePositionTable write path.
     *
     * Ownership note: lcms's stream IO handler takes ownership of the FILE*
     * and closes it internally (cmsCloseIOhandler -> FileClose -> fclose).
     * Therefore we MUST NOT fclose() it ourselves after the save. We use
     * tmpfile() so there is no path to unlink. */
    {
        FILE *fp = tmpfile();
        if (fp) {
            cmsSaveProfileToStream(hProfile, fp);
            /* Do NOT fclose(fp): the library's IO handler already closed it. */
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}