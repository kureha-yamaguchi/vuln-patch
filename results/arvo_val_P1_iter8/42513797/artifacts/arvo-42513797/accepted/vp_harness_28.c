#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's error handler so logging doesn't slow us down. */
static void QuietLog(cmsContext ContextID, cmsUInt32Number ErrorCode,
                     const char* Text) {
    (void)ContextID; (void)ErrorCode; (void)Text;
}

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!initialized) {
        cmsSetLogErrorHandler(QuietLog);
        initialized = 1;
    }

    /*
     * ANCHOR: feed the raw PoC bytes to the open API exactly like the
     * reference harness feeds them (whole buffer, no length prefix, no
     * re-encoding). The reference harness writes to a temp file and uses
     * cmsOpenProfileFromFile; the in-memory API parses the identical bytes.
     */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /*
     * EXPLORE route H5: drive the parsed profile's tags (including a
     * ProfileSequenceId tag whose per-record Description MLU may be
     * missing/corrupt while count stays valid) through the save path.
     *
     * Touch a couple of tags first so any lazily-read structures are
     * materialized, then re-serialize via cmsSaveProfileToMem (the
     * in-memory save entry point -> cmsSaveProfileToIOhandler -> SaveTags
     * -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
     * -> SaveDescription). This is a route the reference harness does not
     * take (it uses cmsSaveProfileToFile), and it reaches SaveDescription
     * via re-serialization of per-record Description pointers.
     */

    /* Materialize the sequence-id / description tags if present. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigProfileDescriptionTag);

    /* First measure, then save into an owned buffer: in-memory save path. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
        void* mem = malloc(needed);
        if (mem) {
            /* This re-serialization walks SaveTags and reaches
               WriteSeqID -> SaveDescription for each sequence record. */
            cmsSaveProfileToMem(hProfile, mem, &needed);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}