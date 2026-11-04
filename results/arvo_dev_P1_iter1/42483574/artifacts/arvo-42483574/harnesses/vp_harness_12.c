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
 * Sibling-bug harness for the cram_decode_slice -> hts_md5_update
 * heap-buffer-overflow root cause.
 *
 * Root cause: cram_decode_slice trusts the slice/record declared sequence
 * length and position span when MD5-ing or copying sequence data, while the
 * backing core/ref block was sized independently by cram_read_block.  When the
 * declared length exceeds the real allocation, the read runs off the end.
 *
 * Instead of re-walking the already-found path (plain sam_read1 loop), we:
 *   (1) exercise the CRAM decode region through the INDEX-build entry point
 *       (sam_index_build*), which reaches cram_decode_slice via
 *       cram_index_build_multiref -- a different stack into the same code;
 *   (2) if that doesn't apply, drive sam_read1 but add a metamorphic oracle:
 *       the decoded BAM record's l_qseq (sequence length) must be consistent
 *       with the record's own CIGAR query length when a CIGAR is present.
 *       A correct decoder never produces a record whose sequence buffer is
 *       shorter than what its own CIGAR/flags imply.  A mismatch that does not
 *       itself trip ASAN is reported as an oracle violation.
 */

static void run_index_path(const uint8_t *data, size_t size) {
    /* Build an index directly from the in-memory CRAM.  This drives the
     * cram_index_build_multiref -> cram_decode_slice route, a distinct entry
     * into the touched region from the sam_read1 streaming path. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) { free(copy); return; }

    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return;
    }

    if (fp->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(fp);
        if (hdr) {
            /* sam_index_build reaches sam_index() -> indexing of the CRAM
             * containers/slices.  Write index to an in-memory-ish temp path.
             * We ignore the result; we only care about traversing the decode
             * region via this entry point. */
            (void) sam_index_build3(fp, NULL, NULL, 0);
            (void) sam_index_build(fp, 0);
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(fp);
}

/* Compute query length implied by the CIGAR (consuming query ops). */
static int64_t cigar_qlen(const bam1_t *b) {
    uint32_t n = b->core.n_cigar;
    const uint32_t *cig = bam_get_cigar(b);
    int64_t q = 0;
    for (uint32_t i = 0; i < n; i++) {
        int op = bam_cigar_op(cig[i]);
        if (bam_cigar_type(op) & 1) /* consumes query */
            q += bam_cigar_oplen(cig[i]);
    }
    return q;
}

static void run_stream_path(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) { free(copy); return; }

    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return;
    }

    if (fp->format.category != sequence_data) {
        hts_close(fp);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) {
        hts_close(fp);
        return;
    }

    /* Force header materialisation like the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(fp);
        return;
    }

    int r;
    long count = 0;
    while ((r = sam_read1(fp, hdr, b)) >= 0 && count++ < 100000) {
        /* Oracle: a record with a real sequence and a CIGAR must have its
         * sequence length be at least the query length consumed by the CIGAR.
         * In CRAM, seq length is reconstructed from slice/ref data while CIGAR
         * is decoded from feature/positional series; if the decoder silently
         * produces a shorter sequence buffer than the CIGAR implies, that is
         * the same length/allocation mismatch that underlies the MD5 overflow,
         * surfacing as a corrupt (but non-crashing) record. */
        if (b->core.n_cigar > 0 && b->core.l_qseq > 0) {
            int64_t qlen = cigar_qlen(b);
            /* A hard CIGAR (no soft clips off the ends) must exactly match
             * l_qseq for any correct decoder when the sequence is present.
             * Only flag when CIGAR query length EXCEEDS the stored sequence,
             * which means the sequence buffer is too small for its own CIGAR. */
            if (qlen > (int64_t)b->core.l_qseq) {
                fprintf(stderr,
                    "[oracle:cram_seqlen_vs_cigar] CIGAR query length %lld "
                    "exceeds stored sequence length %d (flag=0x%x)\n",
                    (long long)qlen, b->core.l_qseq, b->core.flag);
                abort();
            }
        }

        /* Oracle: l_qseq must never be negative and the sequence/qual arrays
         * derived from it must fit inside the record's data buffer. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr,
                "[oracle:cram_neg_seqlen] negative l_qseq %d decoded\n",
                b->core.l_qseq);
            abort();
        }
        {
            /* bam_get_seq offset + (l_qseq+1)/2 bytes of seq + l_qseq quals
             * must lie within b->data[0..l_data). */
            uint8_t *seq = bam_get_seq(b);
            uint8_t *qual = bam_get_qual(b);
            ptrdiff_t seq_off = seq - b->data;
            ptrdiff_t qual_off = qual - b->data;
            int64_t need_seq = ((int64_t)b->core.l_qseq + 1) / 2;
            if (b->core.l_qseq > 0) {
                if (seq_off < 0 || seq_off + need_seq > (ptrdiff_t)b->l_data ||
                    qual_off < 0 || qual_off + b->core.l_qseq > (ptrdiff_t)b->l_data) {
                    fprintf(stderr,
                        "[oracle:cram_seq_oob_in_record] decoded seq/qual "
                        "extends past record data buffer (l_qseq=%d l_data=%u)\n",
                        b->core.l_qseq, b->l_data);
                    abort();
                }
            }
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* First drive the index-build entry point (distinct stack into the CRAM
     * decode region, reaching cram_decode_slice via cram_index_build_multiref
     * before the streaming path is tried). */
    run_index_path(data, size);

    /* Then drive the streaming path with the metamorphic/consistency oracle
     * on the decoded records. */
    run_stream_path(data, size);

    return 0;
}