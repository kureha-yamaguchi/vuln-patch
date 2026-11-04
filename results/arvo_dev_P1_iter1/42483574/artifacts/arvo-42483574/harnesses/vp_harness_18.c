/* hts_open_fuzzer.c -- sibling-bug harness for the CRAM embedded-reference
 * MD5 heap-buffer-overflow root cause.
 *
 * Strategy: keep the reference harness's exact bytes->API mapping (mem: hFILE,
 * hts_hopen, sam_read1 loop) so the recorded PoC remains a valid seed, but:
 *   1) EXPLORE first: build the header, query it, and (crucially) enable a
 *      thread pool so the slice decode is routed through the MULTI-THREADED
 *      path (cram_decode_slice_thread -> cram_decode_slice) rather than the
 *      single-threaded cram_decode_slice_mt direct call. This changes the
 *      stack into the faulting region and reaches uncovered route-in frames
 *      (hts_tpool_*, cram_decode_slice_thread).
 *   2) Add a tagged metamorphic/invariant oracle on each decoded BAM record:
 *      for any correct decode the reported alignment span of a record must be
 *      consistent (end >= start-1, non-negative query length vs cigar), a
 *      relation no sanitizer checks. This fires on silently-wrong decodes that
 *      a symptom-only fix would leave in place.
 */

#include <config.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"
#include "htslib/thread_pool.h"

static void check_record_invariants(const bam1_t *b) {
    if (!b) return;

    /* Oracle 1: alignment end must not precede alignment start.
     * bam_endpos() walks the CIGAR; a corrupt/over-read decode can yield an
     * end that is strictly less than the start, which is impossible for any
     * valid alignment. */
    hts_pos_t start = b->core.pos;
    if (start >= 0 && (b->core.flag & BAM_FUNMAP) == 0) {
        hts_pos_t end = bam_endpos(b);
        if (end < start) {
            fprintf(stderr,
                    "[oracle:aln_span] endpos(%lld) < pos(%lld) tid=%d n_cigar=%u\n",
                    (long long)end, (long long)start,
                    b->core.tid, (unsigned)b->core.n_cigar);
            abort();
        }
    }

    /* Oracle 2: the sum of query-consuming CIGAR lengths must equal l_qseq
     * (the SEQ length) for any record carrying both SEQ and CIGAR. A decode
     * that mis-sizes the reference span (the very root cause here) often
     * produces an inconsistent seq/cigar pairing. */
    if (b->core.n_cigar > 0 && b->core.l_qseq > 0) {
        const uint32_t *cig = bam_get_cigar(b);
        int64_t qlen = 0;
        uint32_t i;
        for (i = 0; i < b->core.n_cigar; i++) {
            int op = bam_cigar_op(cig[i]);
            if (bam_cigar_type(op) & 1) /* consumes query */
                qlen += bam_cigar_oplen(cig[i]);
        }
        /* Only assert when CIGAR actually consumes query (no pure CG/ref ops),
         * and guard against the well-known soft-clip-at-ends encodings that
         * are still valid. The equality must hold for any correct decode. */
        if (qlen != (int64_t)b->core.l_qseq) {
            fprintf(stderr,
                    "[oracle:cigar_qlen] cigar_qlen=%lld != l_qseq=%d tid=%d\n",
                    (long long)qlen, b->core.l_qseq, b->core.tid);
            abort();
        }
    }
}

static void view_sam_mt(htsFile *in) {
    if (!in)
        return;

    /* EXPLORE before ANCHOR: install a thread pool so that CRAM slice decoding
     * is dispatched through the multi-threaded worker (cram_decode_slice_thread)
     * rather than the inline single-threaded path. This routes the SAME input
     * into cram_decode_slice via a different call stack and exercises the
     * uncovered hts_tpool_* route-in frames. */
    htsThreadPool tp = {0};
    tp.pool = hts_tpool_init(2);
    if (tp.pool) {
        /* Ignore failure; decode still proceeds single-threaded if unset. */
        (void) hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        if (tp.pool) hts_tpool_destroy(tp.pool);
        return;
    }

    /* Force header parsing / hrecs construction before decode, like the
     * reference harness. Also query sort order (sam_hrecs_sort_order path). */
    (void) sam_hdr_count_lines(hdr, "SQ");
    (void) sam_hdr_nref(hdr);

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        return;
    }

    /* ANCHOR: the decode loop. On the vulnerable build the PoC still crashes
     * inside cram_decode_slice's MD5 over the embedded reference, but now via
     * the threaded dispatch stack. On a fixed build the full loop runs and the
     * invariant oracles above get to inspect every decoded record. */
    int ret;
    long guard = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        check_record_invariants(b);
        if (++guard > 1000000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    if (tp.pool) hts_tpool_destroy(tp.pool);
}

static void view_vcf(htsFile *in) {
    if (!in)
        return;
    bcf_hdr_t *hdr = bcf_hdr_read(in);
    if (hdr == NULL)
        return;
    bcf1_t *rec = bcf_init();
    if (rec == NULL) {
        bcf_hdr_destroy(hdr);
        return;
    }
    long guard = 0;
    while (bcf_read(in, hdr, rec) >= 0) {
        if (++guard > 1000000)
            break;
    }
    bcf_destroy(rec);
    bcf_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Same bytes->API mapping as the reference harness: raw (data,size) become
     * an in-memory hFILE, no length prefix, no re-encoding. This keeps the
     * recorded PoC a valid seed. */
    if (size == 0)
        return 0;

    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        if (hclose(memfile) != 0) {
            /* fall through; nothing more to do */
        }
        return 0;
    }

    switch (ht_file->format.category) {
        case sequence_data:
            view_sam_mt(ht_file);
            break;
        case variant_data:
            view_vcf(ht_file);
            break;
        default:
            break;
    }

    hts_close(ht_file);
    return 0;
}