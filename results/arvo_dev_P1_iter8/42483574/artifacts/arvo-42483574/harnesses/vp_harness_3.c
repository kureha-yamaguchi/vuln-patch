#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H4: cram_index_build_multiref route.
 *
 * The recorded crash is a heap-buffer-overflow READ inside hts_md5_update,
 * reached from cram_decode_slice when a multi-reference / embedded-ref slice
 * declares a ref_seq_span larger than the block that actually supplies the
 * reference bytes.  The PoC reaches that site through the normal read path
 * (sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
 *  cram_decode_slice_mt -> cram_decode_slice).
 *
 * This harness opens a DIFFERENT route into the same cram_decode_slice body:
 * the CRAM index builder.  sam_index_build() on a CRAM file walks each
 * container/slice and, for multi-reference slices (hdr->ref_seq_id == -2),
 * calls cram_index_slice -> cram_index_build_multiref -> cram_decode_slice,
 * making the same ref_seq_start / ref_seq_span assumptions while iterating
 * embedded reference bytes.  A span that overruns the embedded reference
 * block therefore produces the same out-of-bounds read along a call path
 * the normal sam_read1 route never touches.
 *
 * We keep the PoC's bytes-to-API mapping (hopen "mem:" + hts_hopen over the
 * raw (data,size)) so the recorded CRAM seed remains valid, then drive that
 * same parsed file through the index-build entry point.
 */

static int initialised = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialised) {
        /* Quieten logging once; keeps per-input work small/fast. */
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }

    if (size == 0)
        return 0;

    /* Same byte mapping as the reference harness: raw bytes into a mem hFILE. */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    /* Only pursue sequence/CRAM-style inputs; indexing needs a header. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing, matching the reference harness's warmup. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * NEW ROUTE: build an index in-memory.  For CRAM this drives
     * cram_index_build, which decodes each slice (including multi-reference
     * ref_seq_id == -2 slices via cram_index_build_multiref -> cram_decode_slice)
     * and hence can reach the unchecked ref_seq_span MD5 hashing site.
     *
     * sam_index_build3 writes the index to the given filename; we send it to
     * /dev/null so no temp file is left behind.  The decode work (the part
     * that can overflow) happens regardless of where the output goes.
     *
     * min_shift 0 selects the native CRAM .crai index style.
     */
    int min_shift_variants[2] = {0, 14};
    size_t i;
    for (i = 0; i < 2; i++) {
        int rc = sam_index_build3(in->fn ? in->fn : "data",
                                  "/dev/null",
                                  min_shift_variants[i],
                                  1 /* nthreads */);
        (void) rc;
        /* The library closes/owns its own internal state; we just continue. */
        if (rc < 0)
            break;
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}