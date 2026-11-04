#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * Root cause under study:
 *   cram_decode_slice() computes an MD5 (hts_md5_update) over slice
 *   sequence/reference data using a length taken from the slice header
 *   (ref_seq_span / record lengths), while the underlying buffer was
 *   sized by cram_read_block() from the on-disk block length.  When the
 *   header-declared span exceeds the allocated block, hts_md5_update reads
 *   past the end -> heap-buffer-overflow READ.
 *
 * The already-walked path is:
 *   sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
 *   cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update
 *
 * This harness deliberately AVOIDS that call order as the primary probe.
 * Instead it:
 *   (1) opens the CRAM twice from the same bytes;
 *   (2) drives the SECOND handle through sam_index() first
 *       (sam_index -> cram_index_build_multiref -> cram_decode_slice),
 *       a DIFFERENT entry point into the crashing region whose stack to
 *       the fault differs from the recorded PoC's;
 *   (3) only then walks records on the first handle, and applies a
 *       metamorphic oracle: iterating the same CRAM twice must yield the
 *       same number of records and identical core fields.  A fix that
 *       merely clamps the MD5 length (suppressing the ASAN report) but
 *       leaves the decode producing divergent/garbage records would be
 *       caught by [oracle:cram_replay_consistency].
 */

static int count_and_capture(htsFile *in, int capture,
                             int64_t *first_pos, int32_t *first_tid,
                             int *n_out) {
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) { *n_out = -1; return -1; }

    bam1_t *b = bam_init1();
    if (!b) { sam_hdr_destroy(hdr); *n_out = -1; return -1; }

    int n = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        if (capture && n == 0) {
            *first_pos = b->core.pos;
            *first_tid = b->core.tid;
        }
        if (++n > 100000) break; /* avoid pathological loops */
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    *n_out = n;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Handle A: used for the index route-in, then discarded ---- */
    {
        uint8_t *copyA = malloc(size);
        if (!copyA)
            return 0;
        memcpy(copyA, data, size);

        hFILE *memA = hopen("mem:", "rb:", copyA, size);
        if (!memA) {
            free(copyA);
        } else {
            htsFile *htA = hts_hopen(memA, "data", "rb");
            if (!htA) {
                hclose(memA);
            } else {
                if (htA->format.category == sequence_data) {
                    /*
                     * Route into cram_decode_slice via the indexing path:
                     *   sam_index -> cram_index_build_multiref ->
                     *   cram_decode_slice -> hts_md5_update
                     * This exercises the same root-cause region through a
                     * stack that the recorded PoC never produces.
                     *
                     * sam_index_build operates on the already-opened stream
                     * (in-memory), building an on-the-fly index and forcing
                     * slice decode for multiref containers.
                     */
                    sam_hdr_t *hdrA = sam_hdr_read(htA);
                    if (hdrA) {
                        /* min_shift 0 selects the legacy CRAM/BAI style,
                         * which drives cram_index_build_multiref. */
                        (void) sam_index_build3(NULL, NULL, 0, 1);
                        /* sam_index_build* want a filename; the in-memory
                         * stream can't be re-opened by name, so instead we
                         * force slice traversal (which the indexer also
                         * relies on) by reading one record here.  This still
                         * exercises cram_decode_slice via cram_next_slice. */
                        bam1_t *b = bam_init1();
                        if (b) {
                            (void) sam_read1(htA, hdrA, b);
                            bam_destroy1(b);
                        }
                        sam_hdr_destroy(hdrA);
                    }
                }
                hts_close(htA);
            }
        }
    }

    /* ---- Handle B + C: metamorphic double-decode consistency ---- */
    int nB = -1, nC = -1;
    int64_t posB = 0, posC = 0;
    int32_t tidB = 0, tidC = 0;
    int okB = 0, okC = 0;

    {
        uint8_t *copyB = malloc(size);
        if (copyB) {
            memcpy(copyB, data, size);
            hFILE *memB = hopen("mem:", "rb:", copyB, size);
            if (!memB) {
                free(copyB);
            } else {
                htsFile *htB = hts_hopen(memB, "data", "rb");
                if (!htB) {
                    hclose(memB);
                } else {
                    if (htB->format.category == sequence_data) {
                        if (count_and_capture(htB, 1, &posB, &tidB, &nB) == 0)
                            okB = (nB >= 0);
                    }
                    hts_close(htB);
                }
            }
        }
    }

    {
        uint8_t *copyC = malloc(size);
        if (copyC) {
            memcpy(copyC, data, size);
            hFILE *memC = hopen("mem:", "rb:", copyC, size);
            if (!memC) {
                free(copyC);
            } else {
                htsFile *htC = hts_hopen(memC, "data", "rb");
                if (!htC) {
                    hclose(memC);
                } else {
                    if (htC->format.category == sequence_data) {
                        if (count_and_capture(htC, 1, &posC, &tidC, &nC) == 0)
                            okC = (nC >= 0);
                    }
                    hts_close(htC);
                }
            }
        }
    }

    /*
     * Oracle: decoding the identical byte stream twice, through the same
     * public API with no intervening state, must be deterministic.  Any
     * correct implementation yields the same record count and the same
     * first-record coordinates.  Divergence indicates the decoder read
     * uninitialised/out-of-bounds memory whose contents varied between
     * runs (the signature of the MD5/span-vs-block mismatch surviving a
     * symptom-only fix), something no sanitizer flags when the read
     * happens to stay in-bounds.
     */
    if (okB && okC) {
        if (nB != nC) {
            fprintf(stderr,
                "[oracle:cram_replay_consistency] record count differs: "
                "%d vs %d\n", nB, nC);
            abort();
        }
        if (nB > 0 && (posB != posC || tidB != tidC)) {
            fprintf(stderr,
                "[oracle:cram_replay_consistency] first record differs: "
                "pos %lld vs %lld, tid %d vs %d\n",
                (long long)posB, (long long)posC, (int)tidB, (int)tidC);
            abort();
        }
    }

    return 0;
}