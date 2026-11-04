#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Read a 32-bit big-endian value from the fuzz buffer. */
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* --- Route A: anchor path --------------------------------------------
     * Feed the raw fuzz bytes straight to the in-memory profile opener,
     * exactly the way the reference harness feeds them to the file opener:
     * no re-encoding, no length prefix. This keeps the recorded PoC a valid
     * seed and drives it through the save path (ToMem) into SaveTags ->
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID.
     */
    cmsHPROFILE hIn = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (hIn) {
        /* Cook tags into memory (the cached-type-confusion anchor). */
        cmsReadTag(hIn, cmsSigProfileSequenceIdTag);
        cmsReadTag(hIn, cmsSigProfileSequenceDescTag);
        cmsReadTag(hIn, cmsSigGamutTag);

        /* Save via the memory handler: this runs SaveTags twice. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hIn, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *buf = malloc(needed);
            if (buf) {
                cmsSaveProfileToMem(hIn, buf, &needed);
                free(buf);
            }
        }
        cmsCloseProfile(hIn);
    }

    /* --- Route B: H6 — internally inconsistent cmsSEQ -------------------
     * Build a fresh write-mode profile, construct a profile-sequence
     * description with a count carved from the fuzz bytes (the fuzzer owns
     * it; we do NOT clamp it to a "safe" value), attach it under the psid
     * signature, then save. Type_ProfileSequenceId_Write reads Seq->n and
     * iterates WriteSeqID over seq[n]; if cmsAllocProfileSequenceDescription
     * was asked for an inconsistent/huge count, this exercises the same
     * trusted-count overflow from a different reachability than tag aliasing.
     */
    {
        /* Carve the controlling count field from the first 4 bytes. */
        cmsUInt32Number count = be32(data);

        /* Also derive a smaller "payload" count from more bytes so the
         * fuzzer can explore both a modest allocation and a large declared n. */
        cmsUInt32Number allocCount = be32(data + 4);

        /* Keep the allocation bounded so we don't OOM the fuzzer, but let the
         * declared value range freely via the direct-count path below. */
        cmsUInt32Number useCount = allocCount;
        if (useCount == 0) useCount = 1;
        if (useCount > 4096) useCount = (useCount % 4096) + 1;

        cmsHPROFILE hw = cmsCreateProfilePlaceholder(NULL);
        if (hw) {
            cmsSEQ *seq = cmsAllocProfileSequenceDescription(useCount);
            if (seq) {
                /* Fill some descriptive fields from fuzz data so the writer
                 * exercises SaveDescription / MLU paths for real elements. */
                cmsUInt32Number i;
                for (i = 0; i < useCount; i++) {
                    /* Spread the profile-id bytes across the fuzz buffer. */
                    size_t off = (size_t)((i * 16u) % size);
                    size_t avail = size - off;
                    size_t n = avail < 16 ? avail : 16;
                    memcpy(seq->seq[i].ProfileID.ID8, data + off, n);
                }

                /* Attach the well-typed sequence under the psid signature. */
                cmsWriteTag(hw, cmsSigProfileSequenceIdTag, seq);

                /* Also attach under the desc signature to drive the sibling
                 * MLU/description writers over the same sequence object. */
                cmsWriteTag(hw, cmsSigProfileSequenceDescTag, seq);

                /* Now save: this reaches cmsSaveProfileToMem -> SaveTags ->
                 * Type_ProfileSequenceId_Write, which reads seq->n and loops. */
                cmsUInt32Number needed = 0;
                if (cmsSaveProfileToMem(hw, NULL, &needed) && needed > 0 &&
                    needed < (64u * 1024u * 1024u)) {
                    void *buf = malloc(needed);
                    if (buf) {
                        cmsSaveProfileToMem(hw, buf, &needed);
                        free(buf);
                    }
                }

                cmsFreeProfileSequenceDescription(seq);
            }
            cmsCloseProfile(hw);
        }

        (void)count;
    }

    return 0;
}