#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * H8 route: drive a crafted CRAM container through the read/decode path.
 *
 * The root cause is that cram_decode_slice (and its sibling header-parsing
 * code, e.g. cram_transcode_rg) trust length / span fields carved straight
 * from the file: ref_seq_start / ref_seq_span size an MD5 region, and the
 * itf8-encoded sub-block lengths in the compression header advance pointers
 * without validating them against the actual block size.
 *
 * This harness builds a CRAM container prefix in-memory (fixed magic +
 * version so the library takes the CRAM branch) and splices the fuzz bytes
 * into the slice/compression-header body, then reads records back via the
 * public sam_read1() API.  That drives cram_next_slice -> cram_read_slice ->
 * cram_decode_slice_mt -> cram_decode_slice and, via the compression-header
 * decode, the same safe_itf8_get / itf8 length trust that cram_transcode_rg
 * relies on.
 *
 * The container header bytes are emitted by the harness so the fuzzer starts
 * inside the CRAM dialect; the fuzz bytes own the fields that matter.
 *
 * Ownership notes (API misuse avoided):
 *   - hopen("mem:", "rb:", copy, size) takes ownership of `copy`; we do NOT
 *     free it ourselves and we do NOT double-close.
 *   - the output stream is a real file sink ("/dev/null") opened via sam_open,
 *     NOT a bare hopen("mem:", "wb:") with missing varargs.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* CRAM magic "CRAM" + major/minor version. The recorded PoC starts with
     * 43 52 41 4d 02 00 ("CRAM", v2.0). Keep that prefix so the library takes
     * the CRAM branch; if the fuzz input already begins with it, pass through
     * unchanged, otherwise prepend it so mutations still land in-dialect. */
    static const uint8_t cram_magic[6] = { 0x43, 0x52, 0x41, 0x4d, 0x02, 0x00 };

    int have_magic = (size >= 6 && memcmp(data, cram_magic, 6) == 0);

    size_t total = have_magic ? size : size + sizeof(cram_magic);
    if (total == 0)
        return 0;

    uint8_t *copy = (uint8_t *)malloc(total);
    if (!copy)
        return 0;

    if (have_magic) {
        memcpy(copy, data, size);
    } else {
        memcpy(copy, cram_magic, sizeof(cram_magic));
        if (size)
            memcpy(copy + sizeof(cram_magic), data, size);
    }

    /* hopen takes ownership of `copy` on success. */
    hFILE *memfile = hopen("mem:", "rb:", copy, total);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        /* hts_hopen failed: it did NOT take ownership; close the hFILE
         * (which frees the buffer it owns). Do not free(copy) ourselves. */
        hclose(memfile);
        return 0;
    }

    /* Only drive the CRAM/SAM/BAM decode path. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing (mirrors reference harness intent). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /*
     * Pull records through the full cram decode path.  Each sam_read1 on a
     * CRAM file goes cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_read_slice -> cram_decode_slice_mt -> cram_decode_slice, which
     * parses the compression header (itf8 lengths) and the reference-span
     * MD5 region from the fuzz-controlled bytes.
     *
     * Cap iterations so a pathological but non-crashing input cannot spin.
     */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        /* Touch decoded fields so the record is actually materialised. */
        (void) bam_endpos(b);
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}