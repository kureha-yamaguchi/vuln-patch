#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Root cause under study (cram_decode_slice, cram/cram_decode.c:~2292):
 *   The slice MD5 / reference consumption reads ref_seq_span bytes out of a
 *   block whose size is decided independently in cram_read_block.  When the
 *   embedded / external reference block is shorter than ref_seq_span implies,
 *   hts_md5_update (or the reference copy) runs off the end of the heap buffer.
 *
 * The already-found crash walks: view_sam -> sam_read1 -> cram_get_bam_seq
 * with default required_fields (all).  To add new evidence we drive the SAME
 * CRAM byte shape through DIFFERENT configurations of the same region:
 *
 *   Pass A: required_fields restricted so SAM_SEQ is NOT requested.  This
 *           changes which branch of cram_decode_slice runs (the cram_get_ref
 *           call is skipped), exercising the ref bookkeeping / MD5 path under a
 *           distinct precondition -> different stack to any fault in the region.
 *
 *   Pass B: full required_fields, independent re-open of identical bytes.
 *
 * Oracle [oracle:reccount]: two independent decodes that both run to completion
 *   (neither reporting a read error) over byte-identical input must yield the
 *   same number of records.  The required-fields setting controls which columns
 *   are materialised, not how many records exist, so a divergence in the record
 *   count between the two passes reveals state corruption / mis-sized decoding
 *   in the slice path that no sanitizer would flag.
 */

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile); /* releases copy via hts_hopen semantics on success only */
        return NULL;
    }
    return fp;
}

/*
 * Returns record count (>=0) on a clean iteration, or -1 if the library
 * reported a hard read error (so we do not treat rejected input as a mismatch).
 */
static long decode_count(htsFile *fp, int required_fields) {
    if (!fp)
        return -1;

    /* Only meaningful / accepted for CRAM; harmless no-op guard otherwise. */
    if (fp->format.format == cram && required_fields >= 0) {
        hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS, required_fields);
    }

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr)
        return -1;

    /* Force header parsing, matching the reference harness behaviour. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return -1;
    }

    long n = 0;
    int ret;
    int hard_error = 0;
    while ((ret = sam_read1(fp, hdr, b)) >= 0) {
        n++;
        if (n > (1L << 20)) /* runaway guard */
            break;
    }
    if (ret < -1)
        hard_error = 1;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);

    return hard_error ? -1 : n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Pass A: restricted required fields (no SAM_SEQ) -> different branch in
     * cram_decode_slice's reference / MD5 handling. */
    htsFile *fpA = open_mem(data, size);
    long countA = -1;
    int is_cram = 0;
    if (fpA) {
        is_cram = (fpA->format.format == cram);
        /* SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS, deliberately NO SAM_SEQ. */
        int rf = SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS;
        countA = decode_count(fpA, rf);
        hts_close(fpA);
    }

    /* Pass B: full fields, independent re-open of identical bytes. */
    htsFile *fpB = open_mem(data, size);
    long countB = -1;
    if (fpB) {
        countB = decode_count(fpB, SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS |
                                   SAM_MAPQ | SAM_CIGAR | SAM_RNEXT | SAM_PNEXT |
                                   SAM_TLEN | SAM_SEQ | SAM_QUAL | SAM_AUX);
        hts_close(fpB);
    }

    /* Oracle: for CRAM input that both passes decoded cleanly, the number of
     * records is independent of which columns were requested. */
    if (is_cram && countA >= 0 && countB >= 0 && countA != countB) {
        fprintf(stderr,
                "[oracle:reccount] CRAM record count differs by required_fields: "
                "restricted=%ld full=%ld\n",
                countA, countB);
        abort();
    }

    return 0;
}