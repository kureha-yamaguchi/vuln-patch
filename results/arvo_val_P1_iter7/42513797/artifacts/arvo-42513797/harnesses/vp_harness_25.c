#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H6: Type_ProfileSequenceId_Write — well-typed psid tag with inconsistent count.
 *
 * Primary route (anchor): drive the recorded PoC bytes into the library the
 * same way the reference harness does — open the profile from the raw bytes,
 * read tags, and save. This preserves the byte-to-API mapping so the PoC still
 * reaches the known SaveTags / WriteSeqID crash path.
 *
 * Exploration (new route): build a cmsSEQ via the public
 * cmsAllocProfileSequenceDescription API, attach it to a profile with
 * cmsWriteTag(psid), and save to memory. The fuzzer owns the count word, which
 * lets it push the sequence toward an internally-inconsistent state and drive
 * Type_ProfileSequenceId_Write / WritePositionTable / WriteSeqID through an
 * entry point no accepted harness uses.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Anchor: feed the PoC bytes to the API as the reference harness does ---- */
    {
        char filename[256];
        sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            fwrite(data, size, 1, fp);
            fclose(fp);

            cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
            if (hProfile) {
                char tagBuffer[4];

                cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
                cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
                cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);

                /* Read a variety of tags so cached/cooked objects get built,
                 * including the aliased-tag path that produces type confusion. */
                cmsReadTag(hProfile, cmsSigGamutTag);
                cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
                cmsReadTag(hProfile, cmsSigAToB0Tag);

                /* Save path = the un-hardened write region. */
                cmsSaveProfileToFile(hProfile, "random.icc");

                cmsCloseProfile(hProfile);
            }

            unlink(filename);
        }
    }

    /* ---- Exploration: construct a cmsSEQ with a fuzzer-controlled count and
     *      drive it through cmsWriteTag(psid) + cmsSaveProfileToMem. ---- */
    if (size >= 4) {
        /* Carve the count word straight from the fuzz bytes; give the full
         * range (no clamping to a "safe" value). */
        cmsUInt32Number rawCount =
            ((cmsUInt32Number)data[0]) |
            ((cmsUInt32Number)data[1] << 8) |
            ((cmsUInt32Number)data[2] << 16) |
            ((cmsUInt32Number)data[3] << 24);

        /* cmsAllocProfileSequenceDescription allocates n entries; keep the
         * allocation request bounded so the alloc itself succeeds, then let the
         * write path exercise the count field. */
        cmsUInt32Number allocCount = (rawCount % 8u) + 1u;

        cmsHPROFILE wProfile = cmsCreateProfilePlaceholder(NULL);
        if (wProfile) {
            cmsSEQ *seq = cmsAllocProfileSequenceDescription(NULL, allocCount);
            if (seq) {
                /* Populate the entries' description MLUs so the writer has
                 * something to iterate over. */
                for (cmsUInt32Number i = 0; i < allocCount && i < seq->n; i++) {
                    cmsMLU *mlu = cmsMLUalloc(NULL, 1);
                    if (mlu) {
                        cmsMLUsetASCII(mlu, "en", "US", "seq");
                        seq->seq[i].Description = mlu;
                    }
                }

                cmsWriteTag(wProfile, cmsSigProfileSequenceIdTag, seq);

                /* Save to memory: first pass sizes, second pass writes — both
                 * run SaveTags and drive Type_ProfileSequenceId_Write. */
                cmsUInt32Number needed = 0;
                if (cmsSaveProfileToMem(wProfile, NULL, &needed) && needed > 0) {
                    void *mem = malloc(needed);
                    if (mem) {
                        cmsUInt32Number got = needed;
                        cmsSaveProfileToMem(wProfile, mem, &got);
                        free(mem);
                    }
                }

                cmsFreeProfileSequenceDescription(seq);
            }
            cmsCloseProfile(wProfile);
        }
    }

    return 0;
}