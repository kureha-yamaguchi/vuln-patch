#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's logging so the fuzzer stays fast and we never
   get tripped up by error-handler side effects. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* text)
{
    (void)id; (void)code; (void)text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    if (!initialized) {
        cmsSetLogErrorHandler(QuietLog);
        initialized = 1;
    }

    if (size < 128)   /* must at least carry an ICC header */
        return 0;

    /* ANCHOR: feed the PoC bytes verbatim to the in-memory profile parser,
       exactly as the reference harness feeds them to the file parser. No
       re-encoding, no length prefix. The recorded PoC is a valid seed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the version so the SaveTags path's cmsGetProfileVersion is
       exercised on the fuzzed header (route-in not used by prior harnesses
       in combination with the stream save below). */
    cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    (void)ver;

    /* ---- NEW ROUTE: re-serialize through cmsSaveProfileToStream into an
       in-memory FILE*, driving SaveTags -> every Write handler including
       WriteSeqID along the stream wrapper rather than the mem/file ones. */
    char   *streamBuf = NULL;
    size_t  streamLen = 0;
    FILE   *ms = open_memstream(&streamBuf, &streamLen);

    cmsBool streamOK = FALSE;
    if (ms) {
        streamOK = cmsSaveProfileToStream(hProfile, ms);
        fflush(ms);
        fclose(ms);   /* flushes final size into streamLen */
    }

    /* ---- Cross-path oracle: compute the same profile's saved size through
       the in-memory save path. SaveTags runs its size accounting
       (Icc->TagSizes[i] = io->UsedSpace - Begin) identically regardless of
       which IOHANDLER backs it; a correct implementation MUST emit the same
       total byte count on both paths. A disagreement means SaveTags produced
       inconsistent output for the same parsed tag state -- precisely the
       class of count/size divergence the reported overflow stems from, even
       in builds where the overflow itself was suppressed. */
    cmsUInt32Number memBytes = 0;
    cmsBool memOK = cmsSaveProfileToMem(hProfile, NULL, &memBytes);

    if (streamOK && memOK) {
        /* Only compare when both paths claim success; guard against the
           library legitimately rejecting the profile on one path. */
        if ((size_t)memBytes != streamLen) {
            fprintf(stderr,
                "[oracle:savetags-size] stream save produced %zu bytes but "
                "mem save reported %u bytes for the same profile\n",
                streamLen, (unsigned)memBytes);
            free(streamBuf);
            cmsCloseProfile(hProfile);
            abort();
        }
    }

    if (streamBuf)
        free(streamBuf);

    cmsCloseProfile(hProfile);
    return 0;
}