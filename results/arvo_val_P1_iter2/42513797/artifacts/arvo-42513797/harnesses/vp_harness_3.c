#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the profile directly from memory: a different route-in than the
       reference harness's file-based cmsOpenProfileFromFile, but the same
       bytes-to-API mapping (raw profile bytes, no re-encoding). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the version-dependent decision path that SaveTags consults. */
    (void) cmsGetProfileVersion(hProfile);

    /* Drive the save path through cmsSaveProfileToMem.
       Pass #1: sizing pass (BytesNeeded only). This runs the whole
       cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write ->
       WritePositionTable -> WriteSeqID chain against a NULL io handler. */
    cmsUInt32Number BytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) && BytesNeeded > 0) {

        /* Pass #2: real serialization into an exactly-sized buffer.
           This runs SaveTags a second time with the real io handler,
           exercising SetLinks and the directory-rewrite part of
           WritePositionTable along the way. */
        void *Mem = malloc(BytesNeeded);
        if (Mem) {
            cmsUInt32Number Written = BytesNeeded;
            if (cmsSaveProfileToMem(hProfile, Mem, &Written)) {

                /* Metamorphic oracle: the size reported by the sizing pass
                   must equal the size actually produced by the writing pass.
                   Any correct serializer must agree with its own two-pass
                   accounting; a mismatch indicates the write path diverged
                   between passes (e.g. a miscounted position table). */
                if (Written != BytesNeeded) {
                    fprintf(stderr,
                        "[oracle:save-mem-size] sizing pass reported %u bytes "
                        "but writing pass produced %u bytes\n",
                        (unsigned)BytesNeeded, (unsigned)Written);
                    abort();
                }
            }
            free(Mem);
        }
    }

    /* Also drive the stream-based save entry point, a sibling route into
       cmsSaveProfileToIOhandler not taken by the file-based reference. */
    {
        char filename[256];
        snprintf(filename, sizeof(filename), "/tmp/libfuzzer_save.%d.icc",
                 (int)0);
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            (void) cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            remove(filename);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}