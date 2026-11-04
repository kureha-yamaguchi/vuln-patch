#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Initialize nothing special; lcms2 self-initializes its default plugins. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
       the whole (data,size) buffer is an ICC profile. The PoC is a full
       1032-byte ICC file; we must not split, prefix, or re-encode it. */

    /* Primary route: open the profile straight from memory (in-memory API,
       fast, no temp files) and round-trip it via cmsSaveProfileToMem. This
       drives cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write
       -> WritePositionTable -> WriteSeqID, which trusts cmsSEQ->n against the
       actually-allocated seq[] array. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number) size);

    if (hProfile != NULL) {

        /* Touch the tag so the profile's in-memory structures are materialized
           exactly like the reference harness does before saving. This also
           forces the ProfileSequenceId / ProfileSequenceDesc tag to be parsed
           into the cmsSEQ structure whose unchecked ->n is the root cause. */
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* --- Route 1: save to memory (two-pass offset+write inside
               cmsSaveProfileToIOhandler), sizing pass. --- */
        cmsUInt32Number BytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) &&
            BytesNeeded > 0 && BytesNeeded < (64u * 1024u * 1024u)) {

            void *mem = malloc(BytesNeeded);
            if (mem != NULL) {
                /* --- Route 2: the actual write pass (io != NULL path in
                       cmsSaveProfileToIOhandler), exercising WriteSeqID via
                       the second SaveTags pass. --- */
                cmsSaveProfileToMem(hProfile, mem, &BytesNeeded);
                free(mem);
            }
        }

        cmsCloseProfile(hProfile);
    }

    return 0;
}