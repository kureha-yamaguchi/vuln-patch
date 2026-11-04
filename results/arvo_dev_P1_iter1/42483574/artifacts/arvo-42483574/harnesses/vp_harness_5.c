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
#include "htslib/thread_pool.h"

/*
 * Root cause under test:
 *   cram_decode_slice() feeds hts_md5_update() a length derived from the
 *   embedded-reference span (ref_seq_span) without validating it against the
 *   actual decompressed block size.  The reference checkout found this on the
 *   single-threaded decode path (cram_decode_slice_mt -> cram_decode_slice).
 *
 * This harness keeps the recorded PoC's bytes-to-API mapping (raw buffer into
 * hopen("mem:")/hts_hopen) but drives the SAME parsed CRAM state through the
 * MULTI-THREADED decode path by attaching a thread pool to the htsFile before
 * reading records.  That routes cram_decode_slice via hts_tpool_dispatch2 and
 * the cram_decode_slice_thread worker, so the identical over-read surfaces on
 * a different call stack (worker thread), exercising cram_decode_slice_mt's
 * dispatch branch, the tpool queue functions, and cram_decode_slice_thread --
 * none of which the single-threaded reference path reaches.
 */

static void hts_close_or_warn(htsFile *f) {
    if (f) hts_close(f);
}

/* Drive one CRAM/SAM htsFile fully through sam_read1, optionally MT. */
static void drive_sam(const uint8_t *data, size_t size, int use_threads) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return;
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return;
    }

    if (in->format.category != sequence_data) {
        hts_close_or_warn(in);
        return;
    }

    htsThreadPool tp = {NULL, 0};
    if (use_threads) {
        /* Small pool: forces the cram_decode_slice_mt dispatch path and the
         * thread-pool queue/result machinery rather than the direct call. */
        tp.pool = hts_tpool_init(2);
        if (tp.pool) {
            /* hts_set_opt attaches the pool to the htsFile (and down to CRAM). */
            if (hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp) != 0) {
                hts_tpool_destroy(tp.pool);
                tp.pool = NULL;
            }
        }
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close_or_warn(in);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        return;
    }

    /* Force header parsing, exercising sam_hdr_fill_hrecs / sort-order. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close_or_warn(in);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        return;
    }

    /* Read records.  On the vulnerable build the embedded-reference over-read
     * fires inside the decode (now on a worker thread for use_threads=1). */
    long nrec = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Oracle: a decoded record's declared sequence length must match the
         * CIGAR-implied / stored lengths consistently.  bam_cigar2qlen over a
         * sane record never exceeds l_qseq by more than the allowed clips.
         * We only check an invariant true for ANY correct decoder: the stored
         * sequence length must be non-negative and the data block must contain
         * at least the bytes the core claims to address. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr,
                    "[oracle:neg_qseq] decoded l_qseq=%d is negative\n",
                    b->core.l_qseq);
            abort();
        }
        /* l_qname + sequence/qual + cigar must fit within b->l_data. */
        {
            uint32_t qname = b->core.l_qname;
            uint32_t ncig  = b->core.n_cigar;
            long seqbytes  = (b->core.l_qseq + 1) / 2; /* 4-bit packed */
            long qualbytes = b->core.l_qseq;
            long need = (long)qname + (long)ncig * 4 + seqbytes + qualbytes;
            if (need > (long)b->l_data) {
                fprintf(stderr,
                        "[oracle:bam_underflow] record fields (%ld) exceed "
                        "l_data (%d): qname=%u ncig=%u qseq=%d\n",
                        need, b->l_data, qname, ncig, b->core.l_qseq);
                abort();
            }
        }
        if (++nrec > 100000) break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_or_warn(in);
    if (tp.pool) hts_tpool_destroy(tp.pool);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* EXPLORE first: run the multi-threaded decode path on the same bytes.
     * This covers cram_decode_slice_mt's dispatch branch, the thread-pool
     * queue functions, and cram_decode_slice_thread -- a different route into
     * the same hts_md5_update over-read region than the single-threaded path
     * already covered by the set. */
    drive_sam(data, size, /*use_threads=*/1);

    /* Then anchor: the plain single-threaded drive, but with the added
     * [oracle:*] record-consistency checks that no sanitizer performs. */
    drive_sam(data, size, /*use_threads=*/0);

    return 0;
}