#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Store a big-endian uint32 */
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * ROUTE A (anchor): feed the raw fuzz bytes to the library exactly the way
     * the reference harness does, then drive them deeper via cmsSaveProfileToFile
     * -- a public save entry point no accepted harness has used yet.  We do NOT
     * read the tags before saving, so any unmodified disk-based tag takes the
     * blind-copy branch in SaveTags (H4: trusted TagSizes[i]/TagOffsets[i]).
     */
    {
        cmsHPROFILE hRaw = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hRaw) {
            /* Save WITHOUT reading any tag -> TagPtrs stay NULL -> blind copy. */
            char filename[256];
            sprintf(filename, "/tmp/libfuzzer_h4.%d.icc", getpid());
            cmsSaveProfileToFile(hRaw, filename);
            unlink(filename);
            cmsCloseProfile(hRaw);
        }
    }

    /*
     * ROUTE B (constructed container for H4): build a minimal ICC profile in the
     * harness with the fixed magic/version header so the library parses it, and
     * splice fuzz-controlled size/offset into one tag-directory entry.  Because
     * we never read that tag, SaveTags runs the blind-copy branch and trusts
     * FileOrig->TagSizes[i] / FileOrig->TagOffsets[i] -- exactly the fields we
     * hand to the fuzzer here.  A huge size or out-of-range offset over-reads the
     * source IOhandler during the save.
     */
    {
        /* Need some bytes to carve controlling fields from. */
        if (size >= 8) {
            const uint32_t header_size = 128;      /* ICC header */
            const uint32_t tag_count   = 1;
            const uint32_t dir_size    = 4 + tag_count * 12; /* count + entries */
            uint32_t base = header_size + dir_size;

            /* Make a profile with a little payload room after the directory. */
            uint32_t payload = (uint32_t)size; /* use fuzz bytes as tag payload */
            uint32_t total = base + payload;
            if (total < base) /* overflow guard */
                return 0;

            uint8_t *buf = (uint8_t *)calloc(1, total);
            if (buf) {
                /* --- ICC header --- */
                put_be32(buf + 0, total);          /* profile size */
                /* 4..8 preferred CMM: leave 0 */
                put_be32(buf + 8, 0x02100000);     /* version 2.1 */
                memcpy(buf + 12, "mntr", 4);       /* device class */
                memcpy(buf + 16, "RGB ", 4);       /* color space */
                memcpy(buf + 20, "XYZ ", 4);       /* PCS */
                memcpy(buf + 36, "acsp", 4);       /* magic */

                /* --- Tag directory --- */
                put_be32(buf + header_size, tag_count);

                /* One directory entry at header_size+4 :
                 *   signature(4) offset(4) size(4)
                 * Use a well-supported signature so a type handler exists and
                 * SaveTags proceeds down the copy branch.  Here cmsSigProfileDescriptionTag.
                 */
                uint8_t *entry = buf + header_size + 4;
                put_be32(entry + 0, (uint32_t)cmsSigProfileDescriptionTag);

                /* Fuzzer OWNS the offset and size fields -- do NOT clamp them. */
                uint32_t fuzz_offset = ((uint32_t)data[0] << 24) |
                                       ((uint32_t)data[1] << 16) |
                                       ((uint32_t)data[2] << 8)  |
                                       ((uint32_t)data[3]);
                uint32_t fuzz_size   = ((uint32_t)data[4] << 24) |
                                       ((uint32_t)data[5] << 16) |
                                       ((uint32_t)data[6] << 8)  |
                                       ((uint32_t)data[7]);
                put_be32(entry + 4, fuzz_offset);  /* attacker-controlled offset */
                put_be32(entry + 8, fuzz_size);    /* attacker-controlled size   */

                /* --- Payload region: the rest of the fuzz bytes --- */
                if (payload > 0)
                    memcpy(buf + base, data, payload);

                cmsHPROFILE hProfile = cmsOpenProfileFromMem(buf, total);
                if (hProfile) {
                    /*
                     * Deliberately do NOT call cmsReadTag / cmsReadRawTag here:
                     * TagPtrs[0] stays NULL and TagOffsets[0] is non-zero, so
                     * SaveTags takes the blind-copy branch, seeking to the
                     * fuzz-controlled offset and reading fuzz-controlled size
                     * from the source IOhandler (H4).
                     */
                    char fn2[256];
                    sprintf(fn2, "/tmp/libfuzzer_h4b.%d.icc", getpid());
                    cmsSaveProfileToFile(hProfile, fn2);
                    unlink(fn2);
                    cmsCloseProfile(hProfile);
                }

                free(buf);
            }
        }
    }

    return 0;
}