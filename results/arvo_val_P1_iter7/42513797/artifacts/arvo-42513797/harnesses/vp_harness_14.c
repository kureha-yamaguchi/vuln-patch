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

    /* Keep the reference harness's byte-to-API mapping exactly:
       write the raw bytes to a file and open it read-only. The PoC
       was shaped for exactly this mapping. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /*
         * H4 route: SaveTags blind-copy path.
         *
         * Do NOT read or modify the tags first: we want TagPtrs[i] to
         * remain NULL so SaveTags takes the raw-copy branch that trusts
         * FileOrig->TagSizes[i] / TagOffsets[i] and seeks/reads the
         * source IOhandler. An oversized size field or out-of-range
         * offset in the parsed directory produces an over-read on the
         * source handler during save.
         *
         * We reach this via cmsSaveProfileToFile — a region entry point
         * not exercised by the other harnesses (they use ToMem/Close).
         */

        /* New route #1: save to a file. This drives the whole
           cmsSaveProfileToFile -> cmsSaveProfileToIOhandler -> SaveTags
           chain. The library owns the output IOhandler entirely. */
        char outname[256];
        sprintf(outname, "/tmp/libfuzzer.%d.out.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, outname);
        unlink(outname);

        /* New route #2: save to a stream. lcms wraps the FILE* in a
           stream IOhandler and closes it itself inside
           cmsSaveProfileToIOhandler/cmsCloseIOhandler, so we must NOT
           fclose it ourselves (that was the earlier double-free). We
           hand the library a fresh FILE* and let it own it. */
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *sfp = fopen(streamname, "wb");
        if (sfp) {
            /* cmsSaveProfileToStream does NOT close the stream itself;
               it wraps it with cmsOpenIOhandlerFromStream and closes
               that wrapper, which fflushes but leaves the FILE* for the
               caller to close. To stay safe and avoid any ambiguity in
               ownership across lcms versions, only fclose if the save
               reported failure (in which case nothing claimed it). */
            cmsBool rc = cmsSaveProfileToStream(hProfile, sfp);
            /* cmsCloseIOhandler for a stream handler does fclose the
               underlying FILE*, so do not fclose here regardless of rc
               to avoid double free. Just unlink the on-disk file. */
            (void)rc;
            unlink(streamname);
        }

        /* Also exercise the mem path as a secondary saver (idempotent
           re-run through the same SaveTags logic with a NULL/mem
           handler), still without cooking any tag. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number n2 = needed;
                cmsSaveProfileToMem(hProfile, mem, &n2);
                free(mem);
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}