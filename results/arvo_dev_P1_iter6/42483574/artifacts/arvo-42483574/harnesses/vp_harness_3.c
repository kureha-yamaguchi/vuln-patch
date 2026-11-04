#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * H3: cram_index_build_multiref
 *
 * Route: build an index over a CRAM file via the public sam_index_build3()
 * API, which for CRAM walks every slice and dispatches multi-reference
 * slices (ref_seq_id == -2) through cram_index_slice ->
 * cram_index_build_multiref -> cram_decode_slice.  That re-runs the same
 * span-derived reference read / md5 path on the index-build code path, which
 * was never range-checked against the allocated block size.
 *
 * We keep the reference harness's bytes-to-API mapping for the main input:
 * (data, size) is handed verbatim to hopen("mem:", ...) so the recorded CRAM
 * PoC remains a valid seed.  We then diverge by opening the same bytes a
 * second time and driving them through the indexing entry point, which no
 * accepted harness exercises.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Route 1: index-build path over the CRAM (the new route) ---- */
    {
        uint8_t *copy = malloc(size);
        if (copy) {
            memcpy(copy, data, size);
            hFILE *memfile = hopen("mem:", "rb:", copy, size);
            if (memfile == NULL) {
                free(copy);
            } else {
                htsFile *in = hts_hopen(memfile, "data", "rb");
                if (in == NULL) {
                    hclose(memfile);
                } else {
                    if (in->format.category == sequence_data) {
                        sam_hdr_t *hdr = sam_hdr_read(in);
                        if (hdr) {
                            /* Carve min_shift from the first byte; give the
                             * fuzzer the whole range (0 => .csi/.crai style,
                             * nonzero => min-shift indexing). */
                            int min_shift = (int)(data[0] & 0x1f);
                            /* sam_index_build3: (fp, fnidx, fntmp, min_shift, nthreads) */
                            (void) sam_index_build3(in, "/tmp/hts_fuzz_idx.crai",
                                                    NULL, min_shift);
                            sam_hdr_destroy(hdr);
                        }
                    }
                    hts_close(in);
                }
            }
        }
    }

    /* ---- Route 2: ordinary read path (anchors the recorded PoC) ---- */
    {
        uint8_t *copy = malloc(size);
        if (!copy)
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
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                (void) sam_hdr_count_lines(hdr, "SQ");
                bam1_t *b = bam_init1();
                if (b) {
                    int n = 0;
                    while (sam_read1(in, hdr, b) >= 0) {
                        if (++n > 100000)
                            break;
                    }
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }
        hts_close(in);
    }

    return 0;
}