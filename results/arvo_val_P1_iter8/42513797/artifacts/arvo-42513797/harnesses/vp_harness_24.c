#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/* H5: SaveDescription route.
 *
 * Anchor: keep the reference harness's exact byte-to-API mapping for the PoC
 * (write (data,size) verbatim to a temp .icc file, open it with
 * cmsOpenProfileFromFile, then cmsSaveProfileToFile re-serializes every tag
 * -> SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
 * WriteSeqID -> SaveDescription(Seq->seq[n].Description)).
 *
 * Explore around it: before the file-save that reproduces the known crash,
 * drive the SAME parsed profile through a different public save entry point
 * (cmsSaveProfileToMem, two-pass sizing then fill) and through the read side
 * of the sequence/description MLU data (cmsReadTag on the sequence tags),
 * forcing the library to materialise the per-record Description MLU pointers
 * that SaveDescription later dereferences. This opens a new route into the
 * region (cmsSaveProfileToMem) that the file path alone does not.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!g_init) {
        /* Silence the library's error logging so it doesn't slow us down. */
        cmsSetLogErrorHandler(NULL);
        g_init = 1;
    }

    /* --- Anchor: identical byte-to-API mapping as the reference harness. --- */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* --- Explore the read side of the sequence / description data. ---
         * Reading these tags materialises the cmsSEQ structure and each
         * per-record Description MLU pointer that SaveDescription will later
         * walk; a count/allocation mismatch or a bogus MLU pointer surfaces
         * here or on the subsequent save. */
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* --- New route into the region: in-memory save. ---
         * cmsSaveProfileToMem -> cmsSaveProfileToIOhandler -> SaveTags ->
         * ... -> WriteSeqID -> SaveDescription, without touching the
         * filesystem. Two-pass: size first, then fill. We own MemPtr. */
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
                free(mem);
            }
        }

        /* --- Original crash route, kept exactly: file save. ---
         * This is the path the recorded PoC was shaped for. On the fixed
         * build this returns cleanly and the harness completes. */
        cmsSaveProfileToFile(hProfile, "random.icc");

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}