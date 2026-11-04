#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Root cause under test:
 *   Type_ProfileSequenceId_Write writes Seq->n as the table count, then
 *   WritePositionTable loops i in [0, Seq->n) calling WriteSeqID, which reads
 *   Seq->seq[i].  If Seq->n disagrees with the real allocation of Seq->seq
 *   (as produced when a crafted profile is parsed), WriteSeqID reads past the
 *   array -> heap-buffer-overflow.
 *
 * NEW ROUTE vs the reference (file-based) harness:
 *   - load the fuzzed bytes with cmsOpenProfileFromMem (in-memory parse path)
 *   - force the sequence tags to materialize via cmsReadTag
 *   - re-serialize with cmsSaveProfileToMem (the memory save entry point),
 *     which still funnels through cmsSaveProfileToIOhandler -> SaveTags ->
 *     Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID,
 *     but through a code path no accepted harness drives.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* Parse the profile straight from memory (same bytes-to-API mapping as the
       reference harness: raw buffer, no re-encoding, no length prefix). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the ProfileSequence tags so the cmsSEQ structure is fully
       materialized before we try to write it back out. These are the tags
       whose write handler (Type_ProfileSequenceId_Write) is the crash site. */
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Drive the save through the memory-based entry point. First query the
       required size, then allocate and serialize for real. Both calls run the
       full SaveTags pass pipeline. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsUInt32Number cap = bytesNeeded;
            /* This second pass re-walks SaveTags and reaches WriteSeqID. */
            cmsSaveProfileToMem(hProfile, mem, &cap);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}