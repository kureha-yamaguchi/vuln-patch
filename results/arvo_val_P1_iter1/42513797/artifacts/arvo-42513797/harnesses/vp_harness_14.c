#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Root cause under study: WriteSeqID / WritePositionTable iterate "Count"
 * (== Seq->n) entries, but the backing seq[] array may have been sized from a
 * DIFFERENT, attacker-controlled count during Read (Type_LUT8_Read etc.).
 * The write path trusts Seq->n and walks seq[n] out of bounds.
 *
 * The already-found crash goes through cmsSaveProfileToFile. To add NEW
 * evidence we drive the SAME parsed profile through a DIFFERENT save entry
 * point: cmsSaveProfileToMem (two-call size-query + fill) and
 * cmsSaveProfileToStream. These reach cmsSaveProfileToIOhandler ->
 * SaveTags -> ... -> WriteSeqID along a stack that differs from the
 * file path, and the Mem path exercises the NULL-buffer size-measuring
 * mode that cmsSaveProfileToFile never uses.
 *
 * Added oracle [oracle:mem-size]: cmsSaveProfileToMem is documented to
 * report the exact number of bytes it will write in the query call, and the
 * subsequent fill call must consume exactly that many bytes. Any correct
 * implementation satisfies size(query) == size(fill). A fix that merely
 * silences the overflow but corrupts the length accounting would be caught
 * here even if nothing crashes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping: raw ICC blob on disk. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* EXPLORE BEFORE ANCHOR: open from memory so the parse path is exercised
       first, then probe queries/transforms, then anchor the save paths. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);

    if (hProfile) {
        /* Touch some read/query surface before saving (coverage, no crash
           expected here that isn't the original parse path). */
        (void) cmsGetProfileVersion(hProfile);
        (void) cmsGetProfileContextID(hProfile);

        char tagBuffer[16];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
        cmsReadRawTag(hProfile, cmsSigProfileSequenceDescTag, NULL, 0);
        (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
        (void) cmsReadTag(hProfile, cmsSigGamutTag);

        /* ANCHOR via a DIFFERENT entry point than the known crash:
           cmsSaveProfileToMem with its two-phase size-query / fill protocol.
           Both phases funnel into cmsSaveProfileToIOhandler -> SaveTags ->
           Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */

        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed)) {

            /* Guard against absurd sizes that would just OOM uninformatively. */
            if (needed > 0 && needed < (cmsUInt32Number)(64u * 1024u * 1024u)) {
                void *mem = malloc(needed);
                if (mem) {
                    cmsUInt32Number filled = needed;
                    if (cmsSaveProfileToMem(hProfile, mem, &filled)) {
                        /* [oracle:mem-size] The fill pass must write exactly as
                           many bytes as the query pass promised. Any correct
                           implementation keeps these equal; a divergence means
                           the two passes disagreed about how much the tag table
                           (incl. the ProfileSequenceId position table) occupies
                           -- the same offset/count accounting that the overflow
                           root cause mishandles. */
                        if (filled != needed) {
                            fprintf(stderr,
                                "[oracle:mem-size] query=%u fill=%u disagree\n",
                                (unsigned)needed, (unsigned)filled);
                            abort();
                        }
                    }
                    free(mem);
                }
            }
        }

        /* Also route through the stream entry point for a third distinct
           stack into the same write region. */
        {
            char sname[256];
            sprintf(sname, "/tmp/libfuzzer.%d.strm.icc", (int)getpid());
            FILE *sf = fopen(sname, "wb");
            if (sf) {
                cmsSaveProfileToStream(hProfile, sf);
                fclose(sf);
                unlink(sname);
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}