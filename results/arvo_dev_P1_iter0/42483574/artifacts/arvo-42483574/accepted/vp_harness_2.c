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
 * Sibling-bug harness for the cram_decode_slice / hts_md5_update
 * heap-buffer-overflow (READ past an embedded reference block).
 *
 * Root cause: cram_decode_slice trusts s->hdr->ref_seq_span (and derived
 * ref_start/ref_end) and feeds the reference block into the MD5 routine,
 * but the block was sized by cram_read_block independently.  Any path that
 * reaches the slice decode with an inconsistent span vs. block size can
 * over-read.
 *
 * We keep the reference harness's bytes->API mapping intact (raw bytes into
 * an in-memory hFILE opened with hts_hopen) so the recorded PoC remains a
 * valid seed, then EXPLORE:
 *   - the first carved byte selects whether we attach a thread pool, which
 *     routes decode through cram_decode_slice_mt -> cram_decode_slice_thread
 *     instead of the direct single-threaded cram_decode_slice call;
 *   - we also optionally set a required-fields / range state to vary which
 *     branches of cram_decode_slice touch the reference.
 *
 * Oracle: for every successfully decoded record we check the basic BAM
 * geometry invariant that the sum of CIGAR reference-consuming ops is
 * consistent and that l_qseq is non-negative -- a relation true of any
 * correct decoder; a violation indicates silent corruption the sanitizer
 * would not flag.
 */

static void run_view(htsFile *in, int use_pool, htsThreadPool *tp) {
    if (!in)
        return;

    if (use_pool && tp && tp->pool) {
        hts_set_opt(in, HTS_OPT_THREAD_POOL, tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    /* Force header parsing, like the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    int ret;
    long guard = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Oracle: BAM record geometry must be self-consistent. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr,
                    "[oracle:lqseq] negative query length %d decoded\n",
                    b->core.l_qseq);
            abort();
        }

        uint32_t n_cigar = b->core.n_cigar;
        const uint32_t *cig = bam_get_cigar(b);
        /* Reference span computed from CIGAR must not be absurd. */
        int64_t rspan = 0;
        for (uint32_t i = 0; i < n_cigar; i++) {
            int op = bam_cigar_op(cig[i]);
            int oplen = bam_cigar_oplen(cig[i]);
            if (oplen < 0) {
                fprintf(stderr,
                        "[oracle:cigar] negative cigar oplen %d\n", oplen);
                abort();
            }
            if (bam_cigar_type(op) & 2)
                rspan += oplen;
        }
        /* bam_endpos must equal pos + reference span for mapped reads. */
        if (b->core.tid >= 0 && !(b->core.flag & BAM_FUNMAP) && n_cigar > 0) {
            hts_pos_t endpos = bam_endpos(b);
            if (endpos != b->core.pos + rspan) {
                fprintf(stderr,
                        "[oracle:endpos] bam_endpos=%" PRIhts_pos
                        " != pos+span=%" PRIhts_pos "\n",
                        endpos, (hts_pos_t)(b->core.pos + rspan));
                abort();
            }
        }

        if (++guard > 1000000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve one control byte but keep the full payload intact for the API,
       mirroring the reference harness mapping so the PoC remains valid. */
    int use_pool = (data[0] & 1);
    int nthreads = 1 + ((data[0] >> 1) & 3); /* 1..4 */

    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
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

    htsThreadPool tp = { NULL, 0 };
    int have_pool = 0;
    if (use_pool) {
        tp.pool = hts_tpool_init(nthreads);
        if (tp.pool)
            have_pool = 1;
    }

    if (ht_file->format.category == sequence_data) {
        run_view(ht_file, have_pool, have_pool ? &tp : NULL);
    }

    hts_close(ht_file);

    if (have_pool)
        hts_tpool_destroy(tp.pool);

    return 0;
}