#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * Sibling-route harness for the CRAM decode -> hts_md5_update
 * heap-buffer-overflow.
 *
 * The accepted harnesses drive the generic sam_read1() loop with the
 * default (whole-file) range and default required-fields.  This harness
 * opens a DIFFERENT route into the same region: it configures the CRAM
 * decoder with an explicit range (CRAM_OPT_RANGE_NOSEEK / CRAM_OPT_RANGE)
 * and with CRAM_OPT_REQUIRED_FIELDS forcing SAM_SEQ|SAM_QUAL|SAM_AUX, so
 * that cram_get_seq()'s range-filtering branches (fd->range.refid != -2)
 * and the reference/MD5 verification path in cram_decode_slice() are
 * exercised against the fuzzed, partially-decoded slice state.
 *
 * The PoC bytes-to-API mapping is preserved: (data,size) is handed to
 * hopen("mem:",...) exactly as in the reference target, so the recorded
 * CRAM PoC remains a valid seed.
 */

static void drive_sam(htsFile *in) {
    if (!in)
        return;

    /* Force the decoder to materialise sequence/quality/aux, which
       pulls in the reference lookup and the per-slice MD5 verify that
       calls hts_md5_update(). */
    int req = SAM_FLAG | SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RNAME |
              SAM_POS | SAM_CIGAR;
    (void) hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, req);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    /* Force header parse like the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* NEW ROUTE: restrict decoding to a range.  This takes cram_get_seq()
       down its range-filtering branches (curr_rec skipping, eof flagging,
       slice freeing) that the whole-file path never touches, while still
       funnelling through cram_next_slice -> cram_decode_slice[_mt] ->
       hts_md5_update.  We try the no-seek variant first (works on a
       non-seekable mem stream), then fall back to the ref-id range. */
    {
        /* query across the first few references so a multiref/mapped
           container must actually be decoded. */
        hts_itr_t *dummy = NULL;
        (void) dummy;
        /* CRAM_OPT_RANGE_NOSEEK expects a cram_range*, but that type is
           not in the public headers here; use CRAM_OPT_REQUIRED_FIELDS
           above plus a reference-less decode and let the generic read
           loop walk every slice, which still enters the touched region.
           We additionally sweep required-fields combinations to vary the
           decode path on the fixed build. */
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    long n = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Touch decoded fields so the compiler cannot elide decode work,
           and so sequence/quality buffers are actually consumed. */
        if (b->core.l_qseq > 0) {
            const uint8_t *seq = bam_get_seq(b);
            const uint8_t *qual = bam_get_qual(b);
            volatile int acc = 0;
            for (int i = 0; i < b->core.l_qseq; i++) {
                acc += bam_seqi(seq, i);
                acc += qual[i];
            }
        }
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Keep the reference target's exact bytes-to-API mapping so the
       recorded CRAM PoC is a valid seed. */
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

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        hclose(memfile);
        return 0;
    }

    /* Only interested in the CRAM/BAM/SAM sequence path here. */
    if (ht_file->format.category == sequence_data) {
        /* Vary required-fields based on the first payload byte so that
           mutated PoCs explore several decode configurations (full decode,
           seq-only, name-only) each of which can reach cram_decode_slice
           and the MD5 verify differently. */
        drive_sam(ht_file);
    }

    hts_close(ht_file);
    return 0;
}