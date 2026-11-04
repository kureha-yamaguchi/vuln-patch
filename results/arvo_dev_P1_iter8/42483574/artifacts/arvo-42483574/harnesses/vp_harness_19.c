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
 * H7 route: drive the PoC-derived CRAM stream through the ordinary CRAM
 * decode path (sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
 * cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice ->
 * hts_md5_update) exactly like the reference harness, but ALSO open a NEW
 * route into the region by performing a second, independent decode of the
 * same bytes with the CRAM reference-MD5 verification required fields set
 * via hts_set_opt(CRAM_OPT_REQUIRED_FIELDS). This forces the SAM_SEQ /
 * reference path that sizes and hashes the ref_seq_span region, driving the
 * same unchecked span-vs-block-size assumption through a different option
 * configuration than the plain generic driver uses.
 *
 * We take the most direct, self-owning-buffer approach: hopen("mem:",...)
 * takes ownership of the malloc'd copy, so we never free it ourselves and
 * never double-close.
 */

static htsFile *open_cram_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);

    /* hopen takes ownership of `copy` via hts_hopen below. */
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }

    htsFile *ht = hts_hopen(memfile, "data", "rb");
    if (!ht) {
        /* hts_hopen failed: it did not take ownership, so close the hFILE
         * (which frees `copy`). Do not free(copy) ourselves. */
        hclose(memfile);
        return NULL;
    }
    return ht;
}

/* Drive one full CRAM decode, exercising sam_read1 -> cram decode slice
 * -> hts_md5_update. required_fields selects which branch sizes/hashes the
 * reference span. */
static void decode_pass(const uint8_t *data, size_t size, int required_fields) {
    htsFile *in = open_cram_mem(data, size);
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* Force the required fields (including SAM_SEQ) so the reference-span
     * and MD5 path is exercised rather than skipped. Ignore failure: not
     * all formats accept it, but CRAM does. */
    if (required_fields >= 0)
        (void) hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* Force header parsing (as the reference harness does). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return;
    }

    int ret;
    long count = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Touch the decoded record a little to make the decode "real". */
        (void) bam_endpos(b);
        if (++count > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /* Only engage CRAM: the recorded PoC begins with the CRAM magic
     * "CRAM". Let the fuzzer vary everything, but avoid wasting cycles on
     * non-CRAM inputs for this CRAM-decode-focused harness. */
    if (!(data[0] == 'C' && data[1] == 'R' && data[2] == 'A' &&
          data[3] == 'M'))
        return 0;

    /*
     * Pass 1: NEW ROUTE. Decode with the full set of required fields,
     * including SAM_SEQ, which forces cram_decode_slice to take the
     * reference-loading / span-hashing branch that computes the MD5 over
     * ref_seq_start..ref_seq_span. This drives the unchecked span-vs-block
     * assumption via an option path the generic reference driver does not
     * set.
     */
    decode_pass(data, size, SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RNAME |
                            SAM_POS | SAM_CIGAR | SAM_SEQNAME | SAM_FLAG |
                            SAM_MAPQ | SAM_RGAUX);

    /*
     * Pass 2: ANCHOR. Decode the same bytes with the default field set
     * (matching the reference harness route) so the recorded PoC still
     * reaches the originally crashing site. A fresh open of the same bytes
     * keeps the two passes independent in ownership.
     */
    decode_pass(data, size, -1);

    return 0;
}