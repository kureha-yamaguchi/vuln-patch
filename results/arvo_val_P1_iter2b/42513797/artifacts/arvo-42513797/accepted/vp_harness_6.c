#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root-cause probe for the WriteSeqID / WritePositionTable heap-buffer-overflow.
 *
 * The crash reads Seq->seq[n] while WritePositionTable iterates i<Seq->n.
 * The underlying assumption violated by the PoC: Seq->n (the table Count used
 * to drive the write loop and to allocate ElementOffsets/ElementSizes) is
 * consistent with the actual size of Seq->seq[] built when the tag was read.
 *
 * A sibling bug is any other way to reach that write path with a mismatched
 * or malformed cmsSEQ. We therefore:
 *   - open the profile straight from the PoC bytes (same mapping as reference),
 *   - force the sequence-bearing tags to be materialized via cmsReadTag,
 *   - drive the save path through routes the existing harnesses do not use:
 *       cmsSaveProfileToStream (to a private FILE*), and a second save to mem.
 *
 * Reaching Type_ProfileSequenceId_Write requires the profile actually contain
 * a ProfileSequenceId / ProfileSequenceDesc tag; cmsReadTag ensures the cmsSEQ
 * is constructed before the write path serializes it.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same byte-to-API mapping as the reference harness: raw bytes -> profile.
       Use the in-memory opener so we keep the PoC intact and avoid filesystem
       re-encoding surprises. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Materialize the tags that feed the WriteSeqID / WritePositionTable path.
       Reading these builds the cmsSEQ structure (Seq->n, Seq->seq[]) that the
       write callback later iterates. If they are absent this is a no-op. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* Also touch a couple of other tags so the save pass has plenty to cook,
       matching the generic exercising the reference harness does but not
       re-finding its route. */
    cmsReadTag(hProfile, cmsSigGamutTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);

    /* Route 1 (new): save to a stream (private FILE*), driving
       cmsSaveProfileToStream -> cmsSaveProfileToIOhandler -> SaveTags ->
       Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
    {
        FILE *fp = tmpfile();
        if (fp) {
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
        }
    }

    /* Route 2 (new): size-query + buffered save to memory, exercising the same
       write path a second time via cmsSaveProfileToMem with a real buffer.
       This re-enters SaveTags (two-pass) with the same cmsSEQ. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *buf = malloc(needed);
            if (buf) {
                cmsUInt32Number n2 = needed;
                cmsSaveProfileToMem(hProfile, buf, &n2);
                free(buf);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}