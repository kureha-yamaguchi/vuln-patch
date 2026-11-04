#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Big-endian store helpers (ICC is big-endian). */
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}
static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- Route A: feed the raw fuzz bytes straight through the public
       memory API (the PoC's own mapping, so the seed stays valid). This
       anchors on the recorded dialect and lets mutations explore it. ---- */
    {
        cmsHPROFILE hAnchor = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hAnchor) {
            /* Drive the read path for several pipeline-bearing tags, then a
               round-trip save/reopen to exercise reader+writer together. */
            cmsReadTag(hAnchor, cmsSigAToB0Tag);
            cmsReadTag(hAnchor, cmsSigBToA0Tag);
            cmsReadTag(hAnchor, cmsSigProfileSequenceIdTag);

            cmsUInt32Number need = 0;
            if (cmsSaveProfileToMem(hAnchor, NULL, &need) && need > 0 &&
                need < (64u * 1024u * 1024u)) {
                void *buf = malloc(need);
                if (buf) {
                    if (cmsSaveProfileToMem(hAnchor, buf, &need)) {
                        /* Reopen the serialized form: sibling read of what
                           the writer just emitted from the parsed state. */
                        cmsHPROFILE hRound =
                            cmsOpenProfileFromMem(buf, need);
                        if (hRound) {
                            cmsReadTag(hRound, cmsSigAToB0Tag);
                            cmsCloseProfile(hRound);
                        }
                    }
                    free(buf);
                }
            }
            cmsCloseProfile(hAnchor);
        }
    }

    /* ---- Route B (H5): synthesize an ICC profile whose only tag is an
       8-bit LUT (mft1 / lut8Type) with file-controlled channel counts and
       CLUT grid points, but a SHORT body. The fuzzer owns the counts that
       Type_LUT8_Read trusts when it allocates the pipeline. Reaching the
       read parse with oversized counts vs. a short tag body is the H5 site.
       We then cmsReadTag() the LUT tag to force pipeline construction, and
       round-trip the parsed profile to drive the writer. ---- */
    if (size >= 8) {
        /* Carve controlling fields; give libFuzzer the full byte range. */
        uint8_t inCh   = data[0];        /* input channels   */
        uint8_t outCh  = data[1];        /* output channels   */
        uint8_t clut   = data[2];        /* CLUT grid points  */
        uint16_t inTab = (uint16_t)((data[3] << 8) | data[4]);  /* in table entries  */
        uint16_t outTab= (uint16_t)((data[5] << 8) | data[6]);  /* out table entries */

        /* Payload (remainder) becomes the deliberately-short tag body, so
           that declared counts can exceed what the body supplies. */
        const uint8_t *payload = data + 8;
        size_t payload_len = size - 8;
        if (payload_len > 4096) payload_len = 4096; /* keep it fast/short */

        /* lut8 (mft1) header layout (per ICC):
             4  type signature 'mft1'
             4  reserved (0)
             1  input channels
             1  output channels
             1  CLUT grid points
             1  reserved (0)
             9*4 = 36 matrix (3x3 s15Fixed16)
             2  number of input table entries
             2  number of output table entries
           = 4+4+4+36+2+2 = 52 bytes fixed header, then table/CLUT data. */
        const uint32_t lutHdr = 52;
        uint32_t lutBodyLen = lutHdr + (uint32_t)payload_len;

        /* ICC file: 128-byte header + tag table (count + 1 entry) + tag. */
        const uint32_t hdrSize   = 128;
        const uint32_t tagCount  = 1;
        const uint32_t tagTblSz  = 4 + tagCount * 12;
        const uint32_t tagOffset = hdrSize + tagTblSz;
        /* 4-byte align the tag body region */
        const uint32_t tagAligned = (tagOffset + 3u) & ~3u;
        const uint32_t total = tagAligned + lutBodyLen;

        if (total < (16u * 1024u * 1024u)) {
            uint8_t *prof = (uint8_t *)calloc(1, total);
            if (prof) {
                /* --- ICC header --- */
                put32(prof + 0, total);                 /* profile size */
                memcpy(prof + 4, "lcms", 4);            /* CMM */
                put32(prof + 8, 0x02400000);            /* version 2.4 */
                memcpy(prof + 12, "mntr", 4);           /* device class */
                memcpy(prof + 16, "RGB ", 4);           /* color space  */
                memcpy(prof + 20, "XYZ ", 4);           /* PCS          */
                memcpy(prof + 36, "acsp", 4);           /* magic        */
                /* platform/flags/etc left zero */
                put32(prof + 64, 0);                    /* rendering intent */
                /* PCS illuminant D50 */
                put32(prof + 68, 0x0000f6d6);
                put32(prof + 72, 0x00010000);
                put32(prof + 76, 0x0000d32d);

                /* --- tag table --- */
                put32(prof + hdrSize + 0, tagCount);
                /* Use AToB0 so cmsReadTag(cmsSigAToB0Tag) maps to this LUT. */
                put32(prof + hdrSize + 4 + 0, 0x41324230 /* 'A2B0' */);
                put32(prof + hdrSize + 4 + 4, tagAligned);
                put32(prof + hdrSize + 4 + 8, lutBodyLen);

                /* --- lut8 (mft1) body --- */
                uint8_t *t = prof + tagAligned;
                memcpy(t + 0, "mft1", 4);               /* type sig */
                put32(t + 4, 0);                        /* reserved */
                t[8]  = inCh;                            /* input channels  */
                t[9]  = outCh;                           /* output channels */
                t[10] = clut;                           /* CLUT grid pts   */
                t[11] = 0;                              /* reserved */
                /* identity-ish matrix is fine; leave zero/fuzz-free */
                put16(t + 48, inTab);                   /* in table entries  */
                put16(t + 50, outTab);                  /* out table entries */
                if (payload_len) memcpy(t + 52, payload, payload_len);

                cmsHPROFILE hLut = cmsOpenProfileFromMem(prof, total);
                if (hLut) {
                    /* Force the pipeline read — this is Type_LUT8_Read. */
                    void *pipe = cmsReadTag(hLut, cmsSigAToB0Tag);
                    (void)pipe;

                    /* Round-trip: writer walks whatever the reader built. */
                    cmsUInt32Number need = 0;
                    if (cmsSaveProfileToMem(hLut, NULL, &need) && need > 0 &&
                        need < (64u * 1024u * 1024u)) {
                        void *obuf = malloc(need);
                        if (obuf) {
                            if (cmsSaveProfileToMem(hLut, obuf, &need)) {
                                cmsHPROFILE hR =
                                    cmsOpenProfileFromMem(obuf, need);
                                if (hR) {
                                    /* Metamorphic: a tag that read as a
                                       valid pipeline on the first profile
                                       must still read as a non-NULL pipeline
                                       after an exact save/reopen cycle.
                                       Disagreement means the writer emitted
                                       state the reader can no longer honor. */
                                    void *p2 =
                                        cmsReadTag(hR, cmsSigAToB0Tag);
                                    if (pipe != NULL && p2 == NULL) {
                                        fprintf(stderr,
                                            "[oracle:lut8-roundtrip] "
                                            "AToB0 pipeline read OK before "
                                            "save but NULL after save/reopen "
                                            "(in=%u out=%u clut=%u)\n",
                                            (unsigned)inCh,
                                            (unsigned)outCh,
                                            (unsigned)clut);
                                        abort();
                                    }
                                    cmsCloseProfile(hR);
                                }
                            }
                            free(obuf);
                        }
                    }
                    cmsCloseProfile(hLut);
                }
                free(prof);
            }
        }
    }

    return 0;
}