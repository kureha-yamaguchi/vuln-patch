#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Silence the library's error handler so logging doesn't slow the fuzzer. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* text) {
    (void)id; (void)code; (void)text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(QuietLog);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
       write the raw fuzz bytes to a file and open it as an ICC profile.
       The recorded PoC is a (malformed) ICC profile, so this is what makes
       it a valid seed. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");

    if (hProfile) {
        /* Touch some tag reads first (matches the reference harness so the
           parsed state is populated the same way the PoC expects). */
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* --- NEW ROUTE into the region ---
           Drive the same re-serialization path through the in-memory save
           API (cmsSaveProfileToMem) BEFORE any file-based save. This reaches
           cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write
           -> WritePositionTable -> WriteSeqID -> SaveDescription (H5) without
           touching the filesystem, and with no FILE* ownership pitfalls.

           Two-call protocol: first query the needed size, then fill. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number got = needed;
                /* This second pass re-walks SaveTags and writes every tag,
                   driving WriteSeqID/SaveDescription over seq[n]. */
                cmsSaveProfileToMem(hProfile, mem, &got);

                /* Metamorphic oracle: if the in-memory save succeeded, the
                   saved blob must be re-openable, and the profile version it
                   reports must match the original's version. A mismatch means
                   the serialize/deserialize round-trip is inconsistent — a
                   relation true of any correct implementation. */
                if (got > 0 && got <= needed) {
                    cmsFloat64Number v0 = cmsGetProfileVersion(hProfile);
                    cmsHPROFILE hRound = cmsOpenProfileFromMem(mem, got);
                    if (hRound) {
                        cmsFloat64Number v1 = cmsGetProfileVersion(hRound);
                        double d = v0 - v1;
                        if (d < 0) d = -d;
                        if (d > 1e-6) {
                            fprintf(stderr,
                                "[oracle:version-roundtrip] %f != %f\n",
                                (double)v0, (double)v1);
                            abort();
                        }
                        cmsCloseProfile(hRound);
                    }
                }
                free(mem);
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}