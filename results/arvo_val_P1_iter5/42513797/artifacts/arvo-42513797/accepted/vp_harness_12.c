#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Feed the PoC bytes to the parser EXACTLY as the reference harness does:
       the raw (data,size) buffer is the ICC profile, no prefix, no re-encode. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch tags similarly to the reference harness so the in-memory structures
       (including any ProfileSequenceId / sequence tag) get materialised. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* ROUTE 1 (NEW ENTRY POINT): cmsSaveProfileToStream.
       This is a public entry not exercised by the accepted set. It wraps the
       stream in an IOhandler and calls cmsSaveProfileToIOhandler with a
       non-NULL io, forcing BOTH the offset pass AND the real write pass #2
       (SetLinks + second SaveTags), which is exactly H6's variant. We drive
       the parsed state through this path FIRST so that on a fixed build the
       whole harness still runs and the fuzzer explores onward. */
    {
        /* Use a real stream backed by a temp file so the second-pass io is
           genuinely non-NULL and pass #2 writers run on the in-memory profile. */
        char fn[256];
        snprintf(fn, sizeof(fn), "/tmp/cms_h6_stream.%d.icc", (int)getpid());
        FILE* fp = fopen(fn, "wb+");
        if (fp) {
            /* cmsSaveProfileToStream -> cmsSaveProfileToIOhandler(hProfile, io)
               with io != NULL: executes pass #1 (offsets) then SetLinks and
               pass #2 (write). The trusted cmsSEQ->n is walked in both passes. */
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            unlink(fn);
        }
    }

    /* ROUTE 2: cmsSaveProfileToMem two-call protocol.
       First call (NULL buffer) computes BytesNeeded via a non-NULL NULL-io pass,
       then the second call performs a real two-pass save into a memory buffer,
       again running pass #2 against the unvalidated sequence count. This drives
       cmsSaveProfileToIOhandler with a non-NULL memory io a second time. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void* mem = malloc(needed);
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