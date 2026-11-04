#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * Sibling-bug harness for the CRAM embedded-reference / md5 overflow.
 *
 * Root cause (from crash report): cram_decode_slice() computes
 *   s->ref_start = s->hdr->ref_seq_start
 *   s->ref_end   = s->hdr->ref_seq_start + s->hdr->ref_seq_span - 1
 * and then feeds s->ref (BLOCK_DATA of the embedded reference block, sized
 * by cram_read_block) plus a span-derived length into hts_md5_update().
 * When the declared span exceeds the actual embedded block size, the md5
 * read runs off the end of the heap allocation.
 *
 * The already-found crash walks the SINGLE-THREADED path:
 *   sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
 *             -> cram_decode_slice_mt -> cram_decode_slice (fd->pool == NULL)
 *
 * This harness instead attaches a thread pool to the htsFile, so
 * cram_decode_slice_mt() takes its OTHER branch and dispatches
 * cram_decode_slice_thread() on a worker thread. The same PoC byte shape
 * then reaches the same faulting md5/ref-span logic along a DIFFERENT stack
 * (via the thread pool), which the fix may not have hardened on that route.
 *
 * It also adds an [oracle:cram_record_span] check: a correctly decoded
 * record's aend must not precede its apos (span must be >= 0). A span that
 * wraps negative is the same class of out-of-bounds span arithmetic that
 * drives the md5 overflow, and no sanitizer flags it when the resulting
 * read happens to stay (barely) in bounds.
 */

static void hts_close_or_abort(htsFile *file) {
    if (hts_close(file) != 0)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Keep the reference harness's bytes->API mapping exactly: the whole
       input is handed to hopen("mem:",...) with no length prefix / reencode,
       so the recorded PoC remains a valid seed. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        abort();
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        if (hclose(memfile) != 0)
            abort();
        return 0;
    }

    /* Only sequence data (SAM/BAM/CRAM) is interesting for this region. */
    if (in->format.category != sequence_data) {
        hts_close_or_abort(in);
        return 0;
    }

    /* --- DIVERGENCE: drive the multi-threaded decode path. ---
       Attaching a shared thread pool makes fd->pool non-NULL inside the
       CRAM reader, so cram_decode_slice_mt() dispatches work to a worker
       thread (cram_decode_slice_thread) rather than calling
       cram_decode_slice() inline. Same input shape, different stack to the
       same ref-span / md5 logic. */
    htsThreadPool tpool = {0};
    int threaded = 0;
    tpool.pool = hts_tpool_init(2);
    if (tpool.pool) {
        if (hts_set_opt(in, HTS_OPT_THREAD_POOL, &tpool) == 0)
            threaded = 1;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        if (threaded)
            hts_tpool_destroy(tpool.pool);
        else if (tpool.pool)
            hts_tpool_destroy(tpool.pool);
        hts_close_or_abort(in);
        return 0;
    }

    /* Force header materialisation (parallels the reference harness). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        if (tpool.pool)
            hts_tpool_destroy(tpool.pool);
        hts_close_or_abort(in);
        return 0;
    }

    int ret;
    long guard = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* [oracle:cram_record_span]
         * For any correctly decoded alignment, the end coordinate derived
         * from (pos + reference-consuming CIGAR length) must not fall before
         * the start coordinate. A negative span is the direct symptom of the
         * same out-of-bounds span arithmetic that sizes the md5 read over
         * the embedded reference; ASan will not notice it when the resulting
         * read happens to land inside the allocation. */
        if (!(b->core.flag & BAM_FUNMAP) && b->core.n_cigar > 0) {
            hts_pos_t start = b->core.pos;
            hts_pos_t end   = bam_endpos(b);
            if (end < start) {
                fprintf(stderr,
                    "[oracle:cram_record_span] decoded record end %lld < "
                    "start %lld (tid=%d n_cigar=%u)\n",
                    (long long)end, (long long)start,
                    b->core.tid, b->core.n_cigar);
                abort();
            }
            /* Also flag absurd spans: a reference-consuming span wider than
             * any plausible contig means the span field was corrupted the
             * same way the embedded-ref span is in the crash. */
            if (b->core.tid >= 0 && b->core.tid < hdr->n_targets) {
                hts_pos_t len = sam_hdr_tid2len(hdr, b->core.tid);
                if (len > 0 && start >= 0 && end > start + len * 2 + 1024) {
                    fprintf(stderr,
                        "[oracle:cram_record_span] decoded span [%lld,%lld) "
                        "exceeds twice contig length %lld (tid=%d)\n",
                        (long long)start, (long long)end,
                        (long long)len, b->core.tid);
                    abort();
                }
            }
        }

        if (++guard > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    if (tpool.pool)
        hts_tpool_destroy(tpool.pool);
    hts_close_or_abort(in);
    return 0;
}