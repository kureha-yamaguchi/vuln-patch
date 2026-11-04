/*  hts_open_fuzzer.c -- sibling-bug harness for the CRAM md5/slice
    heap-buffer-overflow in hts_md5_update via cram_decode_slice.

    Anchor: feed (data,size) to hts_hopen exactly like the reference
    target so the recorded CRAM PoC remains a valid seed.

    Explore: instead of a single pass of sam_read1, we drive the same
    parsed CRAM state through several DIFFERENT API paths and orders:
      - request different SAM field subsets via hts_set_opt (SAM_SEQ etc.)
      - vary multi-threading on/off (the crash frame cram_decode_slice_mt
        only runs when fd->pool exists; the single-thread path when it
        does not).  Toggling this exercises both routes into
        cram_decode_slice.
      - repeated re-open of the same bytes to probe re-entrant decode.

    Oracle: cram_to_bam fills a bam1_t.  For any correct decode the
    record's l_qseq must agree with the storage actually used for the
    sequence/quality (bam_get_seq within b->data bounds).  We also check
    the BAM record's claimed sizes are internally consistent; a decode
    that overruns an embedded reference / md5 region often yields records
    whose l_qname/n_cigar/l_qseq sum exceeds l_data.  Report as an oracle
    rather than relying solely on ASan, so a fix that merely silences the
    md5 read without correcting the size accounting is still caught.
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

static void check_bam_consistency(const bam1_t *b) {
    if (!b || !b->data)
        return;

    /* Recompute the minimum l_data implied by the core fields. */
    uint32_t l_qname = b->core.l_qname;          /* includes NUL + extranul */
    uint32_t n_cigar = b->core.n_cigar;
    int32_t  l_qseq  = b->core.l_qseq;

    if (l_qseq < 0) {
        fprintf(stderr, "[oracle:neg_qseq] l_qseq=%d < 0\n", l_qseq);
        abort();
    }

    /* bytes for each component as laid out in bam1_t::data */
    size_t need = (size_t)l_qname
                + (size_t)n_cigar * 4
                + (size_t)((l_qseq + 1) >> 1)   /* 4-bit packed seq */
                + (size_t)l_qseq;               /* qual */

    if (need > (size_t)b->l_data) {
        fprintf(stderr,
                "[oracle:bam_overrun] implied components %zu exceed l_data %d "
                "(l_qname=%u n_cigar=%u l_qseq=%d)\n",
                need, b->l_data, l_qname, n_cigar, l_qseq);
        abort();
    }

    /* l_extranul must be < 4 and l_qname must accommodate it. */
    if (b->core.l_extranul > 3) {
        fprintf(stderr, "[oracle:extranul] l_extranul=%u > 3\n",
                (unsigned)b->core.l_extranul);
        abort();
    }
    if (l_qname <= b->core.l_extranul) {
        fprintf(stderr,
                "[oracle:qname] l_qname=%u <= l_extranul=%u\n",
                l_qname, (unsigned)b->core.l_extranul);
        abort();
    }
}

static void drive_sam(htsFile *in, int required_fields) {
    if (!in)
        return;

    /* Restrict/expand the decoded fields; SAM_SEQ gates cram_get_ref and
       the embedded-reference md5 handling in cram_decode_slice. */
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    /* Force header parse like the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    long guard = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        check_bam_consistency(b);
        if (++guard > 100000)   /* avoid unbounded loops on crafted input */
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

static void run_once(const uint8_t *data, size_t size,
                     int nthreads, int required_fields) {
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

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        hclose(memfile);   /* hts_hopen failure: we still own memfile */
        return;
    }

    /* Optionally enable a thread pool so decode runs through
       cram_decode_slice_mt / cram_decode_slice_thread rather than the
       synchronous cram_decode_slice path. */
    htsThreadPool tp = {NULL, 0};
    if (nthreads > 0) {
        tp.pool = hts_tpool_init(nthreads);
        if (tp.pool)
            hts_set_opt(ht_file, HTS_OPT_THREAD_POOL, &tp);
    }

    if (ht_file->format.category == sequence_data)
        drive_sam(ht_file, required_fields);

    hts_close(ht_file);

    if (tp.pool)
        hts_tpool_destroy(tp.pool);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Carve a tiny control prefix to steer exploration WITHOUT altering
       the payload semantics: the whole buffer is still handed to the API,
       so the recorded PoC (which starts "CRAM..") still parses as CRAM.
       We derive mode selectors from the first byte only as a *selector*,
       not by stripping it. */
    uint8_t sel = data[0];

    int nthreads = (sel & 1) ? 2 : 0;

    int required_fields;
    switch ((sel >> 1) & 3) {
        case 0: required_fields = SAM_SEQ | SAM_QUAL | SAM_AUX; break;
        case 1: required_fields = INT_MAX; break;   /* all fields */
        case 2: required_fields = SAM_SEQ; break;
        default: required_fields = 0; break;        /* minimal */
    }

    /* Primary run: pass the full buffer exactly like the reference
       harness, keeping the PoC's bytes-to-API mapping intact. */
    run_once(data, size, nthreads, required_fields);

    /* Sibling exploration: the same bytes through the alternate
       threading path, to exercise both cram_decode_slice entry routes. */
    run_once(data, size, nthreads ? 0 : 1,
             required_fields ? required_fields : (SAM_SEQ | SAM_QUAL));

    return 0;
}