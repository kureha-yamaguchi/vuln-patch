#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H6 route: drive CRAM decode through sam_read1 while forcing SAM_SEQ via
 * CRAM_OPT_REQUIRED_FIELDS so the reference / byte_array_stop decode paths
 * (cram_decode_seq -> cram_byte_array_stop_decode_block) run with the
 * declared ref_seq_span, which is the same unvalidated field that the MD5
 * overflow trusts.  We additionally exercise per-record accessors
 * (bam_endpos, bam_aux_get, bam_get_qname) that no accepted harness calls,
 * and apply a metamorphic oracle on the decoded record geometry.
 *
 * The container magic/version is NOT re-encoded: we hand the fuzzer bytes
 * straight to hopen("mem:",...) exactly as the reference harness does, so
 * the recorded CRAM PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Copy the fuzz bytes verbatim into an hFILE memory stream.
       hopen does not take ownership; hts_hopen does on success. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "cram_data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    /* Only pursue sequence data (CRAM/BAM/SAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /*
     * NEW ROUTE: force the decoder to materialise sequence + reference by
     * requesting SAM_SEQ (and others).  This makes cram_decode_slice take
     * the ref/embedded-ref branch and run the byte-array-stop and MD5
     * reference-span logic that the PoC exercises -- but via a decode
     * configuration no accepted harness set.  Carve the required-field mask
     * from the fuzz bytes so libFuzzer can steer which series are decoded.
     */
    int req = SAM_SEQ | SAM_QUAL | SAM_RNAME | SAM_AUX | SAM_CIGAR;
    /* Let the fuzzer also widen/narrow the mask using a carved byte. */
    req |= (int)data[0];
    (void)hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, req);

    /* Decompose multi-threaded races away: keep single-threaded, in-memory. */

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    int n = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /*
         * Metamorphic / invariant oracle on decoded geometry.
         * These accessors (bam_endpos, bam_get_qname, bam_cigar2qlen via the
         * public macros) are not called by any accepted harness, giving a
         * distinct route that still exercises the CRAM decode output.
         *
         * Any correct decode must satisfy: a mapped record (pos >= 0, tid
         * valid) has end position >= its start, and its CIGAR-implied query
         * length matches l_qseq when sequence is present.
         */
        if (b->core.tid >= -1 && b->core.pos >= 0) {
            hts_pos_t endp = bam_endpos(b);
            if (endp < b->core.pos) {
                fprintf(stderr,
                        "[oracle:endpos_before_pos] end=%lld pos=%lld\n",
                        (long long)endp, (long long)b->core.pos);
                abort();
            }
        }

        if (b->core.n_cigar > 0 && (b->core.flag & BAM_FUNMAP) == 0 &&
            b->core.l_qseq > 0) {
            uint32_t *cig = bam_get_cigar(b);
            int64_t qlen = bam_cigar2qlen((int)b->core.n_cigar, cig);
            /* A CIGAR that consumes more query bases than exist in the
               decoded sequence block is an internal inconsistency that any
               correct CRAM decode avoids. */
            if (qlen > (int64_t)b->core.l_qseq) {
                fprintf(stderr,
                        "[oracle:cigar_qlen_exceeds_seq] qlen=%lld l_qseq=%d\n",
                        (long long)qlen, b->core.l_qseq);
                abort();
            }
        }

        /* Touch the qname / aux region to force those blocks to be read. */
        const char *qn = bam_get_qname(b);
        if (qn) {
            /* read one byte to ensure the name block is materialised */
            volatile char c = qn[0];
            (void)c;
        }
        (void)bam_aux_get(b, "MD");
        (void)bam_aux_get(b, "NM");

        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}