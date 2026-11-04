#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/* big-endian store helpers */
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static int g_inited = 0;

static void silent_log(cmsContext ctx, cmsUInt32Number code, const char *txt) {
    (void)ctx; (void)code; (void)txt;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_inited) {
        cmsSetLogErrorHandler(silent_log);
        g_inited = 1;
    }

    /* Need at least a few bytes to carve the controlling LUT8 fields. */
    if (size < 8)
        return 0;

    /*
     * Carve the controlling fields for Type_LUT8_Read directly from the
     * fuzz bytes. These feed input/output channel counts and the CLUT
     * grid-point count, which drive cmsPipelineAlloc-based allocations in
     * the read path. We deliberately do NOT clamp them: the whole point of
     * H5 is to let the read side set up an undersized buffer from
     * file-controlled counts.
     */
    uint8_t inputChan  = data[0];              /* # input channels  */
    uint8_t outputChan = data[1];              /* # output channels */
    uint8_t clutPoints = data[2];              /* CLUT grid points per dim */
    /* The rest of the leading bytes become part of the (short) LUT body. */

    /*
     * We build a minimal but structurally valid ICC profile in memory:
     *   - 128-byte header with 'acsp' magic
     *   - a tag table containing one tag of type lut8Type (mft1)
     *   - a short lut8 tag body whose declared channel/grid counts are
     *     large relative to the actual body length.
     *
     * Layout:
     *   [0..127]   header
     *   [128..131] tag count (=1)
     *   [132..143] tag entry: sig, offset, size
     *   [144..]    lut8 tag body
     */

    const uint32_t headerSize = 128;
    const uint32_t tagCountOff = headerSize;
    const uint32_t tagCount = 1;
    const uint32_t tagDirSize = 4 + tagCount * 12;
    const uint32_t tagDataOff = tagCountOff + tagDirSize; /* 128 + 4 + 12 = 144 */

    /*
     * lut8Type (mft1) body minimal fixed part:
     *   0  : type signature  'mft1' (4)
     *   4  : reserved        (4)
     *   8  : input channels  (1)
     *   9  : output channels (1)
     *   10 : CLUT grid points(1)
     *   11 : padding         (1)
     *   12 : 9x s15Fixed16 matrix (36)
     *   48 : input table entries (2 bytes each * 256 * inputChan)   <-- declared
     *   ...: CLUT                 (clutPoints^inputChan * outputChan)
     *   ...: output table         (2 bytes each * 256 * outputChan)
     *
     * We make the body short: just the fixed 48-byte prefix plus whatever
     * fuzz payload we can splice in. The reader will trust the channel /
     * grid-point counts and attempt to read/allocate far beyond the actual
     * body length -> the H5 sibling condition.
     */

    /* Fixed lut8 prefix is 48 bytes. Append remaining fuzz payload as body. */
    const uint8_t *payload = data + 3;
    size_t payloadLen = size - 3;

    const uint32_t lut8FixedPrefix = 48;
    uint32_t tagDataSize = lut8FixedPrefix + (uint32_t)payloadLen;

    uint32_t totalSize = tagDataOff + tagDataSize;
    /* round up total to 4-byte boundary (ICC alignment, defensive) */
    if (totalSize & 3u) totalSize += 4 - (totalSize & 3u);

    if (totalSize < tagDataOff + tagDataSize) /* overflow guard */
        return 0;
    if (totalSize > (16u * 1024u * 1024u))    /* keep it fast/bounded */
        return 0;

    uint8_t *prof = (uint8_t *)calloc(1, totalSize);
    if (!prof)
        return 0;

    /* ---- Header ---- */
    put32(prof + 0, totalSize);                 /* profile size */
    put32(prof + 4, 0);                          /* CMM */
    put32(prof + 8, 0x02400000);                 /* version 2.4 */
    /* device class 'mntr', color space 'RGB ', PCS 'XYZ ' */
    memcpy(prof + 12, "mntr", 4);                /* profile/device class */
    memcpy(prof + 16, "RGB ", 4);                /* color space          */
    memcpy(prof + 20, "XYZ ", 4);                /* PCS                  */
    /* date/time [24..35] left zero */
    memcpy(prof + 36, "acsp", 4);                /* magic signature      */
    /* platform/flags/manufacturer/model/attributes left zero */
    /* rendering intent [64..67] zero */
    /* PCS illuminant [68..79] zero */
    /* creator [80..83], profile id [84..99], reserved [100..127] zero */

    /* ---- Tag directory ---- */
    put32(prof + tagCountOff, tagCount);         /* number of tags */

    /*
     * Use cmsSigAToB0Tag ('A2B0') which maps to a LUT-type descriptor and
     * whose stored type we set to lut8Type ('mft1'). This is a tag the
     * library will route into the LUT read handlers.
     */
    uint8_t *te = prof + tagCountOff + 4;
    memcpy(te + 0, "A2B0", 4);                   /* tag signature */
    put32(te + 4, tagDataOff);                   /* offset        */
    put32(te + 8, tagDataSize);                  /* size          */

    /* ---- lut8 tag body ---- */
    uint8_t *body = prof + tagDataOff;
    memcpy(body + 0, "mft1", 4);                 /* lut8Type signature */
    put32(body + 4, 0);                          /* reserved           */
    body[8]  = inputChan;                        /* input channels  (fuzzed) */
    body[9]  = outputChan;                       /* output channels (fuzzed) */
    body[10] = clutPoints;                       /* CLUT grid points(fuzzed) */
    body[11] = 0;                                /* padding            */
    /* matrix [12..47] left zero (identity-ish; reader just reads 36 bytes) */

    /* Splice the remaining fuzz payload right after the fixed prefix so the
     * fuzzer owns the (short) table/CLUT data region. */
    if (payloadLen > 0) {
        memcpy(body + lut8FixedPrefix, payload, payloadLen);
    }

    /* ======================================================================
     * ROUTE: read-side exploration (H5).
     * Open the profile from memory, then drive the parse of the LUT tag via
     * public entry points NOT used by the existing save-driven harnesses:
     *   cmsGetTagCount / cmsGetTagSignature / cmsReadTag.
     * cmsReadTag on the A2B0 tag forces Type_LUT8_Read to actually build the
     * pipeline from the file-controlled channel/grid counts -- the exact
     * allocation that was overflowed on the save side.
     * ==================================================================== */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(prof, totalSize);
    if (hProfile) {

        cmsInt32Number nTags = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < nTags; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig == (cmsTagSignature)0)
                continue;
            if (!cmsIsTag(hProfile, sig))
                continue;
            /* Force the type-specific read handler (Type_LUT8_Read) to run
             * and construct the pipeline from the parsed counts. */
            (void)cmsReadTag(hProfile, sig);
        }

        /* Explicitly poke the LUT tag by signature too, in case iteration
         * order or linked tags skip it. */
        (void)cmsReadTag(hProfile, cmsSigAToB0Tag);

        /* Also exercise the raw path for cross-reference. */
        cmsUInt32Number rawSz = cmsReadRawTag(hProfile, cmsSigAToB0Tag, NULL, 0);

        /*
         * Metamorphic oracle: the raw tag size the library reports for the
         * on-disk tag must never exceed the actual bytes we placed on disk
         * for that tag. If the read side computed a size larger than the
         * tag body we provided, it has trusted an in-file count past the
         * real buffer -- the same trusted-count defect this bug family is
         * about -- and any subsequent copy would read OOB.
         */
        if (rawSz != 0 && rawSz > tagDataSize) {
            fprintf(stderr,
                "[oracle:lut8-rawsize] reported raw tag size %u exceeds "
                "on-disk tag body %u\n",
                (unsigned)rawSz, (unsigned)tagDataSize);
            abort();
        }

        cmsCloseProfile(hProfile);
    }

    free(prof);
    return 0;
}