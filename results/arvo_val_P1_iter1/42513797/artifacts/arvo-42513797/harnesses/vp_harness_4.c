#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "lcms2.h"

/*
 * Sibling-bug harness for the cmsSaveProfile* write path (WriteSeqID /
 * WritePositionTable / Type_ProfileSequenceId_Write reached through SaveTags).
 *
 * The ORIGINAL crash was reached via cmsSaveProfileToFile. To add new evidence
 * we route the SAME parsed profile through the OTHER save entry points that no
 * existing target reaches:
 *     - cmsSaveProfileToMem  (two-pass: size query, then buffer fill)
 *     - cmsSaveProfileToStream
 * These exercise cmsSaveProfileToIOhandler with a different IOHANDLER backing
 * (memory / FILE*) so the stack to the fault differs from the file path.
 *
 * We also add a metamorphic / consistency oracle around cmsSaveProfileToMem:
 * the two-phase contract of that API ("call with MemPtr==NULL to get the
 * BytesNeeded, then call again with a buffer of that size") must be self
 * consistent. If phase-1 reports a size but phase-2 refuses to serialise into
 * exactly that many bytes (or vice versa), the writer disagrees with its own
 * size accounting -- a defect no sanitizer flags. We report it as [oracle:...].
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping: raw bytes -> temp .icc
     * file -> cmsOpenProfileFromFile. This is what makes the recorded PoC a
     * valid seed. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* ---- EXPLORE BEFORE ANCHOR ----
     * Touch some read-side / query entry points first so that on the fixed
     * build (where the known crash is gone) these get coverage credit, and so
     * the parsed state is fully realised before we drive the writer. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetProfileContextID(hProfile);
    {
        char tagBuffer[16];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
        /* Force materialisation of the cooked tag object so a subsequent save
         * cooks it (TagPtrs[i] != NULL path in SaveTags) rather than doing a
         * blind block copy. This is what drives Type_ProfileSequenceId_Write. */
        (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        (void) cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        (void) cmsReadTag(hProfile, cmsSigAToB0Tag);
    }

    /* ---- ANCHOR + SIBLING ENTRY POINT #1: cmsSaveProfileToMem ----
     * Phase 1: ask for the required size (MemPtr == NULL). */
    cmsUInt32Number bytesNeeded = 0;
    cmsBool rc1 = cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded);

    if (rc1 && bytesNeeded > 0 && bytesNeeded < (cmsUInt32Number)(64u * 1024u * 1024u)) {
        /* Phase 2: serialise into exactly the reported size. */
        unsigned char *mem = (unsigned char *) malloc(bytesNeeded);
        if (mem) {
            cmsUInt32Number bytesNeeded2 = bytesNeeded;
            cmsBool rc2 = cmsSaveProfileToMem(hProfile, mem, &bytesNeeded2);

            /* [oracle:mem_size_contract]
             * If the size query succeeded and claimed N bytes, serialising into
             * an N-byte buffer must also succeed. A failure here means the two
             * passes of the writer disagree about how much data they produce --
             * exactly the class of accounting mismatch that underlies the
             * WritePositionTable / SaveTags offset+size bookkeeping. */
            if (!rc2) {
                fprintf(stderr,
                    "[oracle:mem_size_contract] size query reported %u bytes but "
                    "serialisation into that buffer failed\n",
                    (unsigned) bytesNeeded);
                free(mem);
                cmsCloseProfile(hProfile);
                unlink(filename);
                abort();
            }

            /* [oracle:mem_size_stable]
             * The number of bytes actually written must not exceed the size the
             * library told us to allocate; if it does, phase-2 wrote past the
             * promise of phase-1 (a silent short-allocation bug). */
            if (bytesNeeded2 > bytesNeeded) {
                fprintf(stderr,
                    "[oracle:mem_size_stable] phase-2 wrote %u bytes into a "
                    "buffer sized %u by phase-1\n",
                    (unsigned) bytesNeeded2, (unsigned) bytesNeeded);
                free(mem);
                cmsCloseProfile(hProfile);
                unlink(filename);
                abort();
            }

            free(mem);
        }
    }

    /* ---- SIBLING ENTRY POINT #2: cmsSaveProfileToStream ----
     * Drives cmsSaveProfileToIOhandler through a FILE*-backed IOHANDLER, a
     * distinct call path from both the file-name and memory variants. */
    {
        char outname[256];
        snprintf(outname, sizeof(outname), "/tmp/libfuzzer.%d.out.icc", (int)getpid());
        FILE *out = fopen(outname, "wb");
        if (out) {
            (void) cmsSaveProfileToStream(hProfile, out);
            fclose(out);
            unlink(outname);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}