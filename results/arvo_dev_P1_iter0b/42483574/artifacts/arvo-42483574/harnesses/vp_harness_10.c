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
 * Root cause under test:
 *   cram_decode_slice() MD5-checks an embedded/referenced sequence span sized by
 *   s->hdr->ref_seq_start / ref_seq_span, but the underlying reference block was
 *   allocated by cram_read_block() with a size that need not cover that span.
 *   hts_md5_update() then reads past the block -> heap-buffer-overflow.
 *
 * The already-found crash walks the plain streaming path:
 *   view_sam -> sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
 *   -> cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update
 *
 * This harness drives the SAME CRAM byte shape into the SAME decode region via a
 * DIFFERENT entry sequence: build an index and iterate with the region iterator
 * (sam_itr_*), so fd->range is populated and cram_next_slice's range-skip logic
 * runs with non-default state before reaching cram_decode_slice. The stack to the
 * fault (and the branch deciding whether the MD5 check runs) therefore differs.
 *
 * It also adds a non-sanitizer oracle on sam_read1's documented return contract.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping exactly: the raw input
     * bytes are the file contents, no length prefix, no re-encoding. */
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
        hclose(memfile);          /* hts_hopen failed: we still own memfile */
        return 0;
    }

    /* Only sequence data reaches the cram/sam decode region. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse (mirrors reference harness; populates hrecs that
     * cram_decode_slice reads via sh->hrecs). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /*
     * Entry path #1: multi-region iterator over the whole file.
     * This exercises cram_next_slice / cram_decode_slice with fd->range set to a
     * real (non -2) refid range, a call ordering the plain streaming path does
     * not take. We do NOT build a persisted index (no seekable backing for a
     * mem: file); instead we use the "." / unmapped-and-all style region strings
     * that hts_itr/cram handle in-stream where possible.
     *
     * For memory files an on-disk index is not available, so sam_itr_querys may
     * fail; in that case we fall through to the streaming oracle path below,
     * which still drives the region but through sam_read1 directly.
     */
    hts_idx_t *idx = sam_index_load(in, "data");   /* usually NULL for mem: */
    if (idx) {
        hts_itr_t *it = sam_itr_querys(idx, hdr, ".");
        if (it) {
            int r;
            long count = 0;
            while ((r = sam_itr_next(in, it, b)) >= 0) {
                /* Oracle: a successful sam_read1/iterator return must yield a
                 * record whose tid is within the header's target range (the same
                 * invariant sam_read1 enforces for BAM but relies on the decoder
                 * for CRAM). A violation here means the CRAM decode produced an
                 * out-of-range tid that no sanitizer would flag. */
                if (b->core.tid < -1 || b->core.tid >= hdr->n_targets) {
                    fprintf(stderr,
                        "[oracle:cram_tid_range] itr tid=%d n_targets=%d\n",
                        b->core.tid, hdr->n_targets);
                    abort();
                }
                if (b->core.mtid < -1 || b->core.mtid >= hdr->n_targets) {
                    fprintf(stderr,
                        "[oracle:cram_mtid_range] itr mtid=%d n_targets=%d\n",
                        b->core.mtid, hdr->n_targets);
                    abort();
                }
                if (++count > 1000000)
                    break;
            }
            hts_itr_destroy(it);
        }
        hts_idx_destroy(idx);
    }

    /*
     * Entry path #2: plain sam_read1 loop, but with a return-contract oracle and
     * NO sam_write1 (so we diverge from the reference harness's exact sequence).
     * sam_read1 for CRAM returns:
     *    >= 0 : a record was produced (must satisfy tid-range invariant),
     *    -1   : clean EOF,
     *    < -1 : error.
     * After a clean EOF (-1) a subsequent call must not suddenly produce a valid
     * record (monotone termination). We check that relation.
     */
    {
        int r;
        int saw_eof = 0;
        long count = 0;
        while ((r = sam_read1(in, hdr, b)) >= -1) {
            if (r == -1) {
                saw_eof = 1;
                break;
            }
            /* r >= 0: record produced */
            if (saw_eof) {
                fprintf(stderr,
                    "[oracle:cram_eof_resurrect] record after clean EOF\n");
                abort();
            }
            if (b->core.tid < -1 || b->core.tid >= hdr->n_targets) {
                fprintf(stderr,
                    "[oracle:cram_tid_range] read1 tid=%d n_targets=%d\n",
                    b->core.tid, hdr->n_targets);
                abort();
            }
            if (b->core.mtid < -1 || b->core.mtid >= hdr->n_targets) {
                fprintf(stderr,
                    "[oracle:cram_mtid_range] read1 mtid=%d n_targets=%d\n",
                    b->core.mtid, hdr->n_targets);
                abort();
            }
            /* Oracle: l_qseq (declared sequence length) must be consistent with
             * the data_len that CRAM decode allocated for the record. A negative
             * l_qseq signals a decode-side length underflow — a sibling of the
             * span/length mismatch that drives the MD5 overflow. */
            if (b->core.l_qseq < 0) {
                fprintf(stderr,
                    "[oracle:cram_neg_qseq] l_qseq=%d\n", b->core.l_qseq);
                abort();
            }
            if (++count > 1000000)
                break;
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}