#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H4: Type_LUT8_Read ('mft1') route.
 *
 * Anchor: parse the fuzzed bytes as an ICC profile in memory
 * (cmsOpenProfileFromMem, same bytes-to-API mapping as the reference harness
 * which used cmsOpenProfileFromFile — the PoC seed remains valid).
 *
 * New route into the region: drive cmsReadTag on a LUT8 ('mft1') tag so
 * Type_LUT8_Read runs and allocates the pipeline whose count can later
 * diverge, then exercise the save path through cmsSaveProfileToStream — a
 * public entry point not covered by the accepted set — writing to a FILE*
 * the library owns (we do NOT fclose it; cmsCloseIOhandler/FileClose does).
 */

static int gInitialized = 0;

/* Suppress lcms error logging noise. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* text)
{
    (void)id; (void)code; (void)text;
}

/* A small, fixed ICC container carrying an 'mft1' (lut8Type) tag, with the
 * LUT8 dimension/count fields owned by the fuzzer. This gives the fuzzer a
 * starting point inside the right dialect; its mutations explore the LUT8
 * read path and the per-channel/grid-point size fields that Type_LUT8_Read
 * uses to size cmsPipelineAlloc. */
static uint8_t* build_lut8_profile(const uint8_t* data, size_t size, size_t* out_len)
{
    /* Layout:
     *   [0..127]   ICC header (128 bytes)
     *   [128..131] tag count = 1
     *   [132..143] tag directory entry: sig 'A2B0', offset, size
     *   [144..]    'mft1' tag body
     */
    const uint32_t tagBodyOff = 144;

    /* carve LUT8 parameters from the fuzz bytes */
    uint8_t inCh  = size > 0 ? data[0] : 3;
    uint8_t outCh = size > 1 ? data[1] : 3;
    uint8_t clut  = size > 2 ? data[2] : 2;

    /* mft1 body:
     *   type sig 'mft1' (4) + reserved (4)
     *   inputChan(1) outputChan(1) clutPoints(1) pad(1)
     *   9 * s15Fixed16 matrix (36)
     *   then input tables, CLUT, output tables (256-entry each for lut8)
     * We keep the body modestly sized and let the declared channel/grid
     * fields (owned by fuzzer) drive the read logic. Remaining fuzz bytes
     * are spliced in as the table payload. */
    size_t matrixSz = 9 * 4;
    size_t headSz   = 8 + 4 + matrixSz; /* sig+rsv + 4 count bytes + matrix */
    size_t payload  = (size > 3) ? (size - 3) : 0;

    size_t bodyLen = headSz + payload;
    size_t total   = tagBodyOff + bodyLen;
    if (total < tagBodyOff) return NULL;

    uint8_t* p = (uint8_t*)calloc(1, total);
    if (!p) return NULL;

    /* ---- ICC header ---- */
    /* profile size (big-endian) */
    p[0] = (uint8_t)(total >> 24);
    p[1] = (uint8_t)(total >> 16);
    p[2] = (uint8_t)(total >> 8);
    p[3] = (uint8_t)(total);
    /* preferred CMM, version */
    p[8]  = 0x02; p[9] = 0x40; /* version 2.4 */
    /* device class 'mntr' */
    memcpy(p + 12, "mntr", 4);
    /* color space 'RGB ' */
    memcpy(p + 16, "RGB ", 4);
    /* PCS 'XYZ ' */
    memcpy(p + 20, "XYZ ", 4);
    /* magic 'acsp' at offset 36 */
    memcpy(p + 36, "acsp", 4);

    /* ---- tag table ---- */
    uint32_t tagCount = 1;
    p[128] = (uint8_t)(tagCount >> 24);
    p[129] = (uint8_t)(tagCount >> 16);
    p[130] = (uint8_t)(tagCount >> 8);
    p[131] = (uint8_t)(tagCount);

    /* tag directory entry at 132: signature 'A2B0' -> maps to lut handling */
    memcpy(p + 132, "A2B0", 4);
    /* offset */
    p[136] = (uint8_t)(tagBodyOff >> 24);
    p[137] = (uint8_t)(tagBodyOff >> 16);
    p[138] = (uint8_t)(tagBodyOff >> 8);
    p[139] = (uint8_t)(tagBodyOff);
    /* size */
    p[140] = (uint8_t)(bodyLen >> 24);
    p[141] = (uint8_t)(bodyLen >> 16);
    p[142] = (uint8_t)(bodyLen >> 8);
    p[143] = (uint8_t)(bodyLen);

    /* ---- mft1 tag body ---- */
    uint8_t* b = p + tagBodyOff;
    memcpy(b, "mft1", 4);   /* lut8Type */
    /* b[4..7] reserved = 0 */
    b[8]  = inCh;
    b[9]  = outCh;
    b[10] = clut;
    b[11] = 0;              /* pad */
    /* matrix b[12..47] left zero */

    /* splice remaining fuzz bytes as table payload */
    if (payload > 0) {
        memcpy(b + 12 + matrixSz, data + 3, payload);
    }

    *out_len = total;
    return p;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!gInitialized) {
        cmsSetLogErrorHandler(QuietLog);
        gInitialized = 1;
    }

    /* --- Route 1: the anchor path --- open the fuzzed bytes directly as a
     * profile (keeps the recorded PoC valid as a seed), and read a LUT tag so
     * Type_LUT8_Read runs when the input carries an 'mft1' body. */
    cmsHPROFILE hAnchor = cmsOpenProfileFromMem((void*)data, (cmsUInt32Number)size);
    if (hAnchor) {
        /* Exercise the LUT8 read path and others; return values ignored. */
        cmsReadTag(hAnchor, cmsSigAToB0Tag);
        cmsReadTag(hAnchor, cmsSigAToB1Tag);
        cmsReadTag(hAnchor, cmsSigProfileSequenceIdTag);

        /* Round-trip through the stream save path: a public entry point not
         * covered by the accepted set. Write to a real FILE* the library owns;
         * do NOT fclose it ourselves (cmsSaveProfileToStream's IOhandler close
         * already calls fclose). */
        FILE* fp = tmpfile();
        if (fp) {
            cmsSaveProfileToStream(hAnchor, fp);
            /* cmsSaveProfileToStream wraps fp in an IOhandler and closes it
             * internally -> the FILE* is already gone; do not touch fp. */
        }

        cmsCloseProfile(hAnchor);
    }

    /* --- Route 2: synthetic 'mft1' container --- start the fuzzer inside the
     * LUT8 dialect so mutations drive Type_LUT8_Read's channel/grid-point size
     * fields directly, then re-serialize via cmsSaveProfileToMem. */
    size_t plen = 0;
    uint8_t* prof = build_lut8_profile(data, size, &plen);
    if (prof) {
        cmsHPROFILE h = cmsOpenProfileFromMem(prof, (cmsUInt32Number)plen);
        if (h) {
            /* Trigger Type_LUT8_Read on the crafted 'mft1' tag. */
            cmsReadTag(h, cmsSigAToB0Tag);

            /* Drive the save path (re-serialization) in memory. */
            cmsUInt32Number needed = 0;
            if (cmsSaveProfileToMem(h, NULL, &needed) && needed > 0 &&
                needed < (16u * 1024u * 1024u)) {
                void* mem = malloc(needed);
                if (mem) {
                    cmsSaveProfileToMem(h, mem, &needed);
                    free(mem);
                }
            }

            cmsCloseProfile(h);
        }
        free(prof);
    }

    return 0;
}