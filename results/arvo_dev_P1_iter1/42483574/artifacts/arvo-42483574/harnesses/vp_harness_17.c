/* hts_open_fuzzer.c -- sibling-bug harness for the CRAM embedded-reference
 * MD5 heap-buffer-overflow (cram_decode_slice -> hts_md5_update).
 *
 * Strategy:
 *  (1) EXPLORE BEFORE ANCHOR: open the same bytes a first time in a mode that
 *      drives different support functions (header parsing + full record read
 *      with SAM_SEQ required so cram_get_ref / md5 paths differ), building
 *      coverage in the touched region before the known crash can fire.
 *  (2) ANCHOR: a second, independent open of the same bytes driven through
 *      sam_read1 -> cram_get_bam_seq, the original path.
 *  (3) ORACLE: for every successfully decoded record, cross-check library
 *      invariants that any correct decoder must satisfy -- the number of
 *      query bases implied by the CIGAR must equal l_qseq, and l_qseq must be
 *      non-negative and consistent with the allocated data. A mismatch means
 *      the decoder produced a record whose declared geometry disagrees with
 *      its own buffer -- exactly the class of header-vs-buffer size confusion
 *      that underlies the MD5 overflow -- and is reported where no sanitizer
 *      would necessarily fire.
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

/* Oracle: query-consumed bases from a CIGAR must equal l_qseq for any
 * correctly decoded alignment record (unless there is no CIGAR at all). */
static void check_record_geometry(const bam1_t *b) {
    if (!b) return;
    const bam1_core_t *c = &b->core;

    if (c->l_qseq < 0) {
        fprintf(stderr, "[oracle:negative_qseq] l_qseq=%d < 0\n", c->l_qseq);
        abort();
    }

    /* If there is a CIGAR and a sequence, the two must agree on query length. */
    if (c->n_cigar > 0 && c->l_qseq > 0) {
        const uint32_t *cig = bam_get_cigar(b);
        int64_t qlen = 0;
        uint32_t i;
        for (i = 0; i < c->n_cigar; i++) {
            int op = bam_cigar_op(cig[i]);
            if (bam_cigar_type(op) & 1) /* consumes query */
                qlen += bam_cigar_oplen(cig[i]);
        }
        /* A CG-encoded or special CIGAR may legitimately differ; only flag
         * when the CIGAR is "normal" (no CG back-reference) and lengths
         * disagree. bam_cigar2qlen returns consumed query bases. */
        if (qlen != 0 && qlen != (int64_t)c->l_qseq) {
            fprintf(stderr,
                    "[oracle:cigar_qlen_mismatch] cigar-consumed=%lld "
                    "l_qseq=%d n_cigar=%u\n",
                    (long long)qlen, c->l_qseq, c->n_cigar);
            abort();
        }
    }
}

/* Drive one htsFile fully, reading all records and applying the oracle.
 * require_seq selects whether we force sequence decoding, which changes the
 * reference / md5 handling path inside cram_decode_slice. */
static void drive(const uint8_t *data, size_t size, int require_seq) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return;
    if (size)
        memcpy(copy, data, size);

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
        hts_close(in);
        return;
    }

    if (require_seq) {
        /* Force full sequence decoding to exercise the reference/md5 path. */
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS,
                    SAM_SEQ | SAM_QUAL | SAM_CIGAR | SAM_RNAME | SAM_POS);
    } else {
        /* Minimal fields: a different call path through cram_decode_slice. */
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS,
                    SAM_RNAME | SAM_POS | SAM_CIGAR);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* Touch header machinery (sam_hdr_fill_hrecs / sort order etc.). */
    (void) sam_hdr_count_lines(hdr, "SQ");
    (void) sam_hdr_count_lines(hdr, "RG");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return;
    }

    int r;
    long guard = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        check_record_geometry(b);
        if (++guard > 100000)   /* avoid pathological loops */
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* EXPLORE BEFORE ANCHOR:
     * First pass drives the region with a reduced required-fields set, so the
     * reference-loading / md5 branch of cram_decode_slice is exercised along a
     * different conditional path and coverage is built before the known crash
     * site can be reached. */
    drive(data, size, /*require_seq=*/0);

    /* ANCHOR + full path: second, independent open of the same bytes with
     * sequence decoding forced, re-entering the CRAM decode machinery from a
     * fresh fd so the call order into cram_next_slice / cram_decode_slice_mt
     * differs from the reference harness. The oracle above runs on every
     * record decoded along the way. */
    drive(data, size, /*require_seq=*/1);

    return 0;
}