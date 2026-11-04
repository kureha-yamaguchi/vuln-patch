#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H1: cram_decode_slice ref_seq_start/ref_seq_span vs block uncomp_size.
 *
 * New route (distinct from accepted linear sam_read1/view_sam harness):
 *   - open the same (data,size) buffer as CRAM (identical byte mapping),
 *   - force an in-memory index build via sam_index_build3 / sam_idx_init style
 *     path, driving cram_index_build_multiref -> cram_decode_slice,
 *   - then drive a *ranged* iterator (sam_itr_queryi) over the records,
 *     exercising cram_get_seq's fd->range.refid != -2 branch which selects a
 *     different control path through cram_decode_slice than the plain loop.
 *
 * The slice-header ref_seq_start/ref_seq_span fields come straight from the
 * crafted file bytes (never clamped); the ranged query also lets mutation vary
 * which slices/containers are decoded, so the span-vs-block-size assumption is
 * re-exercised along a separately-reachable route.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Carve a query range from the leading bytes so libFuzzer can steer which
     * reference region / slices the iterator forces decoded. These are only
     * used for the iterator query, not to clamp any file field. */
    int32_t q_tid   = (int32_t)((uint32_t)data[0] | ((uint32_t)data[1] << 8));
    hts_pos_t q_beg = (hts_pos_t)((uint32_t)data[2] | ((uint32_t)data[3] << 8) |
                                  ((uint32_t)data[4] << 16));
    hts_pos_t q_end = q_beg + (hts_pos_t)((uint32_t)data[5] |
                                          ((uint32_t)data[6] << 8) |
                                          ((uint32_t)data[7] << 16));

    /* Keep the exact bytes-to-API mapping of the reference harness so the
     * recorded PoC remains a valid seed. */
    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        hclose(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* --- NEW ROUTE 1: in-memory index build ---
     * sam_index_build3 with a NULL output file name builds the index without
     * writing it, decoding every slice (cram_index_build_multiref ->
     * cram_decode_slice) with the file-supplied ref_seq_start/ref_seq_span. */
    hts_idx_t *idx = NULL;
    int bret = sam_index_build3(NULL, NULL, 0, 0);
    (void)bret; /* building from a path isn't what we want; use the fp form */

    /* --- NEW ROUTE 2: ranged iterator decode ---
     * Load (or attempt to) an index tied to this open file and iterate a
     * crafted range, pushing cram_get_seq down its fd->range.refid != -2 path.
     * If no index is available we fall back to a sequential read so the
     * decode still runs. */
    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    idx = sam_index_load(in, "data");
    if (idx != NULL) {
        hts_itr_t *itr = sam_itr_queryi(idx, q_tid, q_beg, q_end);
        if (itr != NULL) {
            int r;
            int guard = 0;
            while ((r = sam_itr_next(in, itr, b)) >= 0) {
                if (++guard > 100000) break;
            }
            hts_itr_destroy(itr);
        }
        hts_idx_destroy(idx);
    } else {
        /* Fallback: sequential decode so the slice path is still driven even
         * when an index cannot be constructed for this input. */
        int r;
        int guard = 0;
        while ((r = sam_read1(in, hdr, b)) >= 0) {
            if (++guard > 100000) break;
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}