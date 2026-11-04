#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"
#include "cram/cram.h"

/*
 * H2: cram_read_block.
 *
 * Route divergence from the accepted set:
 *   - Reach the region through the MULTI-THREADED decode path by installing
 *     an hts thread pool on the htsFile (hts_set_opt(HTS_OPT_THREAD_POOL)).
 *     This drives cram_decode_slice via cram_decode_slice_mt ->
 *     hts_tpool_dispatch2 -> cram_decode_slice_thread rather than the inline
 *     single-threaded call that the existing harnesses exercise.
 *
 *   - Add an invariant oracle on cram_read_block itself: for a RAW (method 0)
 *     block, the true length of b->data is comp_size, but cram_read_block
 *     keeps a separately-read uncomp_size without checking uncomp_size ==
 *     comp_size. We open a *second* independent in-memory handle over the
 *     same bytes and walk the raw blocks with cram_read_block, asserting the
 *     relation any correct implementation must preserve. This fires even when
 *     the inflated size does not happen to overflow a downstream consumer.
 */

static int initialised = 0;

/* Scan the container/slice structure of a CRAM file via raw block reads and
 * assert the RAW-block size invariant. Best-effort: bail silently on anything
 * the library rejects so we never report a false positive. */
static void oracle_scan_blocks(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return;
    memcpy(copy, data, size);

    hFILE *mf = hopen("mem:", "rb:", copy, size);
    if (!mf) {
        free(copy);
        return;
    }

    htsFile *hf = hts_hopen(mf, "data", "rb");
    if (!hf) {
        hclose(mf);
        return;
    }

    if (hf->format.format != cram) {
        hts_close(hf);
        return;
    }

    cram_fd *fd = hf->fp.cram;
    if (!fd) {
        hts_close(hf);
        return;
    }

    /* Walk a bounded number of containers / blocks. */
    int containers = 0;
    while (containers++ < 8) {
        cram_container *c = cram_read_container(fd);
        if (!c)
            break;
        if (c->length == 0) {
            cram_free_container(c);
            continue;
        }

        /* Compression header block. */
        cram_block *chb = cram_read_block(fd);
        if (!chb) {
            cram_free_container(c);
            break;
        }
        cram_free_block(chb);

        /* Slice(s): read the slice header block, then its data blocks. */
        int blk;
        /* Read a bounded number of further blocks for this container. */
        for (blk = 0; blk < 64; blk++) {
            cram_block *b = cram_read_block(fd);
            if (!b)
                break;

            /* RAW method == 0: comp_size must equal uncomp_size. A file that
             * declares uncomp_size > comp_size for a RAW block is exactly the
             * root-cause condition; every downstream reader then over-reads. */
            if (b->method == RAW && b->uncomp_size != b->comp_size) {
                fprintf(stderr,
                        "[oracle:raw_block_size] RAW block content_id=%d "
                        "comp_size=%d uncomp_size=%d (must be equal)\n",
                        b->content_id, b->comp_size, b->uncomp_size);
                cram_free_block(b);
                cram_free_container(c);
                hts_close(hf);
                abort();
            }

            cram_free_block(b);
        }

        cram_free_container(c);
    }

    hts_close(hf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    if (!initialised) {
        initialised = 1;
    }

    /* ------------------------------------------------------------------ *
     * Oracle pass: independent handle, raw block walk, size invariant.   *
     * Runs BEFORE the threaded decode so that on a FIXED build (where the *
     * overflow is gone) this still exercises the new route and reports    *
     * any residual invariant violation the symptom fix may have missed.   *
     * ------------------------------------------------------------------ */
    oracle_scan_blocks(data, size);

    /* ------------------------------------------------------------------ *
     * Decode pass: threaded route into cram_decode_slice_mt.             *
     * ------------------------------------------------------------------ */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        hclose(memfile);
        return 0;
    }

    if (ht_file->format.category != sequence_data) {
        hts_close(ht_file);
        return 0;
    }

    /* Install a thread pool so CRAM slice decode is dispatched through the
     * worker-thread path (cram_decode_slice_mt -> cram_decode_slice_thread),
     * a route the existing single-threaded harnesses do not take. */
    htsThreadPool tp = { NULL, 0 };
    tp.pool = hts_tpool_init(2);
    if (tp.pool) {
        if (hts_set_opt(ht_file, HTS_OPT_THREAD_POOL, &tp) != 0) {
            /* fall back to single-threaded if the option is rejected */
            hts_tpool_destroy(tp.pool);
            tp.pool = NULL;
        }
    }

    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        if (tp.pool) hts_tpool_destroy(tp.pool);
        hts_close(ht_file);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(ht_file);
    if (hdr == NULL) {
        sam_close(out);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        hts_close(ht_file);
        return 0;
    }

    (void) sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        sam_close(out);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        hts_close(ht_file);
        return 0;
    }

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        sam_close(out);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        hts_close(ht_file);
        return 0;
    }

    int nrec = 0;
    while (sam_read1(ht_file, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
        if (++nrec > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    sam_close(out);
    hts_close(ht_file);
    if (tp.pool)
        hts_tpool_destroy(tp.pool);

    return 0;
}