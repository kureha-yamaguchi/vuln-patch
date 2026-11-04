#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

static void init_once(void) {
    static int done = 0;
    if (!done) {
        done = 1;
        cmsSetLogErrorHandler(NULL); /* silence */
    }
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/*
 * H4: Type_LUT8_Read ('mft1'). We build a small ICC profile in memory whose
 * tag table points at an 'mft1' LUT8 blob. The LUT8 header carries input
 * channel count, output channel count and CLUT grid-point count fields which
 * we carve directly from the fuzz input (unclamped). We then exercise the
 * read side via cmsReadTag (reaching Type_LUT8_Read -> cmsPipelineAlloc, the
 * site that allocated the buffer in the original crash) and re-serialize via
 * cmsSaveProfileToStream (a save entry point not covered by other harnesses).
 *
 * The anchor mapping is preserved: the raw (data,size) bytes are parsed as an
 * ICC profile. We also pass the raw bytes directly to cmsOpenProfileFromMem so
 * the recorded PoC (which is already a valid-ish profile) drives the same code.
 */

#define HDR 128u

static uint8_t *build_lut8_profile(const uint8_t *data, size_t size, size_t *out_len) {
    /*
     * Layout:
     *  [0..128)      ICC header
     *  [128)         tag count (u32) = 1
     *  [132)         tag entry: sig 'A2B0' (cmsSigAToB0Tag), offset, size
     *  [tagoff)      'mft1' LUT8 blob
     */
    uint32_t tagoff = HDR + 4 + 12;
    /* mft1 header is 48 bytes: type(4) reserved(4) inch(1) outch(1) clut(1)
       pad(1) matrix 9*4 bytes = 36 -> total 48, then tables. */
    uint32_t lut_hdr = 48;

    /* carve sizes from fuzz input */
    uint8_t inch  = size > 0 ? data[0] : 3;
    uint8_t outch = size > 1 ? data[1] : 3;
    uint8_t clut  = size > 2 ? data[2] : 2;

    /* reserve a generous but bounded table area so the read may proceed */
    uint32_t in_tbl_entries  = 256u * (uint32_t)inch;
    uint32_t out_tbl_entries = 256u * (uint32_t)outch;
    /* clut^inch can explode; cap the physical bytes we actually allocate here,
       the library reads fields from the header regardless. */
    uint32_t clut_points = 1;
    for (uint32_t d = 0; d < inch && d < 8; d++) {
        if (clut_points > (1u << 20)) { clut_points = (1u << 20); break; }
        clut_points *= (uint32_t)clut ? (uint32_t)clut : 1u;
    }
    uint32_t clut_entries = clut_points * (uint32_t)outch;

    uint64_t lut_body = (uint64_t)lut_hdr + in_tbl_entries + clut_entries + out_tbl_entries;
    if (lut_body > (8u << 20)) lut_body = (8u << 20); /* keep it fast/small */

    size_t total = (size_t)tagoff + (size_t)lut_body + 64;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return NULL;

    /* ---- ICC header ---- */
    put_be32(buf + 0, (uint32_t)total);            /* profile size */
    memcpy(buf + 4, "lcms", 4);                    /* preferred CMM */
    put_be32(buf + 8, 0x02400000);                 /* version 2.4 */
    memcpy(buf + 12, "mntr", 4);                   /* device class */
    memcpy(buf + 16, "RGB ", 4);                   /* color space */
    memcpy(buf + 20, "XYZ ", 4);                   /* PCS */
    memcpy(buf + 36, "acsp", 4);                   /* signature */
    /* rest of header left zero */

    /* ---- tag table ---- */
    put_be32(buf + HDR + 0, 1);                     /* tag count */
    memcpy(buf + HDR + 4, "A2B0", 4);              /* cmsSigAToB0Tag */
    put_be32(buf + HDR + 8, tagoff);               /* offset */
    put_be32(buf + HDR + 12, (uint32_t)lut_body);  /* size */

    /* ---- 'mft1' LUT8 blob ---- */
    uint8_t *lut = buf + tagoff;
    memcpy(lut + 0, "mft1", 4);                     /* type signature */
    /* reserved [4..8) = 0 */
    lut[8]  = inch;                                 /* input channels  */
    lut[9]  = outch;                                /* output channels */
    lut[10] = clut;                                 /* CLUT grid points */
    lut[11] = 0;                                    /* pad */
    /* matrix [12..48): identity-ish, leave zero (lib handles) */

    /* splice remaining fuzz bytes into the table area so values vary */
    size_t off = 48;
    size_t avail = (size_t)lut_body > off ? (size_t)lut_body - off : 0;
    if (size > 3 && avail) {
        size_t n = size - 3;
        if (n > avail) n = avail;
        memcpy(lut + off, data + 3, n);
    }

    *out_len = total;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size == 0)
        return 0;

    /* ---- Route A (anchor): parse the raw fuzz bytes as an ICC profile,
       preserving the reference harness's bytes->API mapping, and drive the
       save path through cmsSaveProfileToStream (a new entry point). ---- */
    {
        cmsHPROFILE hAnchor = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hAnchor) {
            /* Touch the ProfileSequenceId tag read path and others. */
            cmsReadTag(hAnchor, cmsSigProfileSequenceIdTag);
            cmsReadTag(hAnchor, cmsSigProfileSequenceDescTag);

            /* Re-serialize via a stream (uses cmsSaveProfileToIOhandler -> SaveTags). */
            FILE *tmp = tmpfile();
            if (tmp) {
                cmsSaveProfileToStream(hAnchor, tmp);
                fclose(tmp);
            }
            cmsCloseProfile(hAnchor);
        }
    }

    /* ---- Route B (H4): synthesize an 'mft1' LUT8 profile with
       fuzzer-controlled channel/grid fields and exercise Type_LUT8_Read. ---- */
    {
        size_t plen = 0;
        uint8_t *prof = build_lut8_profile(data, size, &plen);
        if (prof) {
            cmsHPROFILE h = cmsOpenProfileFromMem(prof, (cmsUInt32Number)plen);
            if (h) {
                /* Trigger the LUT8 read: Type_LUT8_Read -> cmsPipelineAlloc */
                void *pipe = cmsReadTag(h, cmsSigAToB0Tag);
                (void)pipe;

                /* Round-trip the (possibly malformed) parsed state back out,
                   exercising SaveTags / the Write handlers on structures whose
                   stored counts may diverge from allocation. */
                FILE *tmp = tmpfile();
                if (tmp) {
                    cmsSaveProfileToStream(h, tmp);
                    fclose(tmp);
                }

                cmsCloseProfile(h);
            }
            free(prof);
        }
    }

    return 0;
}