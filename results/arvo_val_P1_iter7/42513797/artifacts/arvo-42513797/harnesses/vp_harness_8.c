#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3 harness: Type_MPEcurve_Write route.
 *
 * Strategy:
 *   - Anchor on the recorded PoC: parse an in-memory ICC profile from
 *     (data, size) exactly as the reference harness feeds bytes to the API.
 *   - Open a NEW route into the write region not yet exercised by the set:
 *       cmsSaveProfileToStream (via a tmpfile FILE*).
 *     Ownership note: lcms's file/stream IO handler calls fclose() itself
 *     inside cmsCloseIOhandler, so after cmsSaveProfileToStream the FILE*
 *     is already closed -- the harness must NOT fclose() it again.
 *   - Cook multiProcessElement-style tags (DToB*/AToB*/mpet) via cmsReadTag
 *     so the pipeline/MPE objects are in memory, then save, driving
 *     SaveTags -> Type_MPEcurve_Write / WritePositionTable.
 *   - We NEVER pass a profile-owned cmsReadTag pointer back to cmsWriteTag
 *     on the same profile+signature (that caused a harness-induced UAF).
 */

static void init_once(void) {
    static int inited = 0;
    if (!inited) {
        inited = 1;
        /* nothing special required; lcms self-initialises on first use */
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_once();

    /* Feed the raw bytes to the library the same way the reference harness
       does: as an ICC profile image. Use the in-memory API for speed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook multiProcessElement / LUT pipeline tags into memory so that the
       save path later re-serialises them through Type_MPEcurve_Write and
       WritePositionTable. These are the "mpet"/DToB*/AToB* dialects named in
       the root-cause brief. cmsReadTag returns a profile-owned pointer; we
       only read it (to force cooking), we do NOT hand it back to cmsWriteTag. */
    (void) cmsReadTag(hProfile, cmsSigDToB0Tag);
    (void) cmsReadTag(hProfile, cmsSigDToB1Tag);
    (void) cmsReadTag(hProfile, cmsSigBToD0Tag);
    (void) cmsReadTag(hProfile, cmsSigAToB0Tag);
    (void) cmsReadTag(hProfile, cmsSigAToB1Tag);
    (void) cmsReadTag(hProfile, cmsSigBToA0Tag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigGamutTag);

    /* Route 1 (NEW to the set): save through a stream.
       The stream IO handler closes the FILE* on its own, so we must not
       fclose() it afterwards. We use tmpfile() so no path juggling / unlink. */
    {
        FILE *fp = tmpfile();
        if (fp) {
            /* cmsSaveProfileToStream -> cmsSaveProfileToIOhandler -> SaveTags
               -> Type_MPEcurve_Write / Type_ProfileSequenceId_Write.
               On success/failure the stream IO handler owns and closes fp. */
            (void) cmsSaveProfileToStream(hProfile, fp);
            /* Do NOT fclose(fp): lcms already closed it via FileClose. */
        }
    }

    /* Route 2: also drive the memory save path (two SaveTags passes). This is
       cheap and exercises the write region a second way without temp files. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                (void) cmsSaveProfileToMem(hProfile, mem, &needed);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}