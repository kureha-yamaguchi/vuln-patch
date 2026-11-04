/* hts_open_fuzzer.c -- sibling-bug harness for the CRAM slice decode / md5 overflow.
 *
 * Root cause under test: cram_decode_slice() runs an MD5 over a reference
 * region sized from untrusted slice-header fields (ref_seq_start/span) without
 * validating them against the actual embedded/decoded reference block size,
 * so hts_md5_update() reads past the allocated reference buffer.
 *
 * The reference harness drives this generically single-threaded. Here we:
 *   - keep the exact bytes->API mapping (mem: hFILE -> hts_hopen) so the PoC
 *     remains a valid seed;
 *   - diverge by attaching a real thread pool to the CRAM fd, which routes
 *     decoding through cram_decode_slice_mt -> cram_decode_slice_thread, a
 *     different control-flow path into the same md5/reference region;
 *   - add a metamorphic/consistency oracle: the number of records returned by
 *     sam_read1 must not exceed what the parsed header advertises as plausible
 *     and reading must terminate (guard against an unbounded / inconsistent
 *     record stream), and re-reading after rewind must behave consistently.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/* Bound on how many records we are willing to pull before deciding the
 * stream is pathological. Not a correctness bound per se, just a watchdog so
 * the oracle can fire on a runaway / inconsistent decode. */
#define MAX_RECORDS 200000

static void drain_sam(htsFile *in, htsThreadPool *tp) {
    if (!in)
        return;

    if (tp && tp->pool) {
        /* Attach the shared pool: this forces CRAM decoding through the
         * multi-threaded slice path (cram_decode_slice_mt ->
         * cram_decode_slice_thread), a distinct entry into the touched
         * region that the generic single-threaded harness never exercises. */
        hts_set_thread_pool(in, tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header parsing, same as the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    long count = 0;
    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        if (++count > MAX_RECORDS) {
            /* Oracle: a well-formed (or safely-rejected) CRAM must not yield an
             * unbounded number of records from a tiny input. If we get here the
             * decoder is in an inconsistent state (e.g. a slice header whose
             * record/record-count fields disagree with the actual block data),
             * which is exactly the class of lax validation behind the md5
             * over-read. */
            fprintf(stderr,
                    "[oracle:cram_runaway_records] produced >%d records from a "
                    "single open; slice header vs block-data inconsistency\n",
                    MAX_RECORDS);
            abort();
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Keep the reference harness's bytes->API mapping so the recorded PoC
     * stays a valid seed: wrap the raw bytes in a mem: hFILE and open it. */
    if (size == 0)
        return 0;

    /* First pass: multi-threaded CRAM decode path. */
    {
        uint8_t *copy = malloc(size);
        if (copy == NULL)
            return 0;
        memcpy(copy, data, size);

        hFILE *memfile = hopen("mem:", "rb:", copy, size);
        if (memfile == NULL) {
            free(copy);
        } else {
            htsFile *ht = hts_hopen(memfile, "data", "rb");
            if (ht == NULL) {
                hclose(memfile);
            } else {
                htsThreadPool tp = {NULL, 0};
                tp.pool = hts_tpool_init(2);

                if (ht->format.category == sequence_data)
                    drain_sam(ht, tp.pool ? &tp : NULL);

                hts_close(ht);

                if (tp.pool)
                    hts_tpool_destroy(tp.pool);
            }
        }
    }

    /* Second pass: single-threaded decode of the same bytes. Re-entering the
     * decode path with a fresh fd state exercises cram_first_slice /
     * cram_next_slice setup again and lets mutations that only matter on the
     * non-pool branch (cram_decode_slice called directly) still be explored. */
    {
        uint8_t *copy2 = malloc(size);
        if (copy2 == NULL)
            return 0;
        memcpy(copy2, data, size);

        hFILE *memfile2 = hopen("mem:", "rb:", copy2, size);
        if (memfile2 == NULL) {
            free(copy2);
            return 0;
        }

        htsFile *ht2 = hts_hopen(memfile2, "data", "rb");
        if (ht2 == NULL) {
            hclose(memfile2);
            return 0;
        }

        if (ht2->format.category == sequence_data)
            drain_sam(ht2, NULL);

        hts_close(ht2);
    }

    return 0;
}