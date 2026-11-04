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

/*
 * Root-cause probe for the cram_decode_slice / hts_md5_update overflow.
 *
 * The decoder trusts the slice header's ref_seq_start/ref_seq_span to size
 * an MD5 over the reference, but the backing buffer (from cram_read_block)
 * may be smaller -> heap-buffer-overflow READ.
 *
 * We keep the PoC byte-mapping identical (raw bytes -> hopen "mem:" ->
 * hts_hopen -> sam_read1), but:
 *   - add a coordinate-consistency oracle on every decoded record, firing
 *     where no sanitizer checks (logical, not memory, invariants);
 *   - run a second decode pass with different required_fields, so the
 *     reference-loading branch and hence the stack into the touched region
 *     differs from the already-walked path.
 */

static int decode_pass(const uint8_t *data, size_t size, int required_fields,
                       int set_ref_mode) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* Vary the path into cram_decode_slice: toggling SAM_SEQ changes whether
     * cram_get_ref() is called and thus how s->ref is populated. */
    if (required_fields >= 0)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);
    /* Decode-with-no-external-reference mode changes the embedded-ref branch. */
    if (set_ref_mode)
        hts_set_opt(in, CRAM_OPT_DECODE_MD, 0);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse like the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    int ntargets = sam_hdr_nref(hdr);

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    int r;
    long guard = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* ---- coordinate-consistency oracle ------------------------------
         * These are invariants any correct CRAM->BAM decode must satisfy.
         * They cross-check the same header-derived coordinates that size the
         * MD5 region in cram_decode_slice, catching the case where the
         * decoder propagates a span/position that a memory sanitizer would
         * only catch if it happened to overrun an allocation. */
        int32_t tid  = b->core.tid;
        int32_t pos  = (int32_t)b->core.pos;   /* 0-based leftmost */
        int32_t l_qseq = b->core.l_qseq;

        if (tid < -1 || tid >= ntargets) {
            fprintf(stderr,
                "[oracle:tid_range] tid=%d out of [-1,%d)\n", tid, ntargets);
            abort();
        }

        if (tid >= 0) {
            /* Reference span consumed by the alignment must stay within the
             * declared reference length (the quantity that sizes the MD5). */
            hts_pos_t rlen = bam_cigar2rlen(b->core.n_cigar, bam_get_cigar(b));
            hts_pos_t end  = bam_endpos(b);     /* pos + reference span */
            int32_t tlen = sam_hdr_tid2len(hdr, tid);

            if (end < pos) {
                fprintf(stderr,
                    "[oracle:end_before_pos] tid=%d pos=%d end=%lld rlen=%lld\n",
                    tid, pos, (long long)end, (long long)rlen);
                abort();
            }
            if (tlen > 0 && pos >= 0 && end > (hts_pos_t)tlen) {
                /* Mapped alignment extends past the declared reference length.
                 * This is exactly the over-long span the MD5 code trusts. */
                fprintf(stderr,
                    "[oracle:span_past_ref] tid=%d pos=%d end=%lld reflen=%d\n",
                    tid, pos, (long long)end, tlen);
                abort();
            }
            if (rlen < 0) {
                fprintf(stderr,
                    "[oracle:neg_rlen] tid=%d rlen=%lld\n",
                    tid, (long long)rlen);
                abort();
            }
        }

        if (l_qseq < 0) {
            fprintf(stderr, "[oracle:neg_qseq] l_qseq=%d\n", l_qseq);
            abort();
        }

        if (++guard > 1000000)   /* bound runaway loops on crafted input */
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Explore BEFORE anchoring: a pass with reduced required-fields drives
     * the reference-loading / decode branches differently, reaching the
     * touched region along a distinct stack. */
    decode_pass(data, size, SAM_FLAG | SAM_RNAME | SAM_POS | SAM_CIGAR, 1);

    /* Anchor pass: default required fields (SAM_SEQ included), the shape the
     * recorded PoC was built for, now guarded by the coordinate oracle. */
    decode_pass(data, size, -1, 0);

    return 0;
}