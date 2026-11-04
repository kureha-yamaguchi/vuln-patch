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

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
       write the raw fuzz bytes to a file and open with cmsOpenProfileFromFile. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* Touch some tags so the profile's internal structures are populated,
           mirroring the reference harness's read activity. This forces the
           ProfileSequenceId / description tags to be materialized if present. */
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* ROUTE: drive the parsed state through the in-memory save path.
           cmsSaveProfileToMem -> cmsSaveProfileToIOhandler -> SaveTags ->
           Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID ->
           SaveDescription.

           This is a distinct public entry point from the reference harness's
           cmsSaveProfileToFile, with no FILE* ownership hazard. We do a size
           query first (NULL buffer), then an actual serialization into a
           fuzzer-owned heap buffer — both exercise the re-serialization that
           indexes Seq->seq[n] and dereferences the per-record Description MLU. */
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number n = bytesNeeded;
                cmsSaveProfileToMem(hProfile, mem, &n);
                free(mem);
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}