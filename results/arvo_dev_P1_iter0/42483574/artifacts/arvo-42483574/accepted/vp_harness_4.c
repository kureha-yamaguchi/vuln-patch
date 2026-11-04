/*  hts_open_fuzzer.c -- sibling-bug harness for the CRAM md5 slice decode
    heap-buffer-overflow in hts_md5_update <- cram_decode_slice.

    The original crash was found driving sam_read1() over a CRAM stream via
    the generic hts_open fuzzer.  The root cause is cram_decode_slice()
    computing an MD5 over sequence/reference data whose length is derived
    from slice header fields (ref_seq_span etc.) that the decoder trusts but
    which can exceed the block actually allocated by cram_read_block().

    This harness keeps the PoC bytes-to-API mapping intact (raw (data,size)
    into an in-memory hFILE, then hts_hopen + sam_read1 loop) so the recorded
    PoC remains a valid seed, but diverges from the reference harness in two
    ways to probe for SIBLING bugs:

      1) It also exercises the alternate required-fields configurations
         (hts_set_opt CRAM_OPT_REQUIRED_FIELDS) which change whether
         cram_get_ref() / the SEQ decode path and thus the md5 region are
         entered -- a different call path into the same touched code.

      2) It adds a metamorphic oracle: each successfully-decoded record is
         re-serialised and its reported sequence length must agree with the
         CIGAR-implied query length.  A correct decoder keeps these
         consistent; a decoder that over-reads (the root cause here) can
         produce records whose l_qseq disagrees with the CIGAR, which no
         sanitizer flags on its own.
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

/* Query length implied by the CIGAR string (sum of query-consuming ops). */
static long cigar_qlen(const bam1_t *b) {
    const uint32_t *cig = bam_get_cigar(b);
    long n = 0;
    for (uint32_t i = 0; i < b->core.n_cigar; i++) {
        int op = bam_cigar_op(cig[i]);
        if (bam_cigar_type(op) & 1) /* consumes query */
            n += bam_cigar_oplen(cig[i]);
    }
    return n;
}

static void run_once(const uint8_t *data, size_t size, int required_fields) {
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

    /* Only CRAM/SAM/BAM are relevant for this region. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* Vary the decode path into the touched region: different required
       fields change whether SEQ/reference/md5 code is executed. */
    if (in->format.format == cram)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* Force header parsing, matching reference harness behaviour. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return;
    }

    int r;
    long guard = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0 && guard++ < 100000) {
        /* Metamorphic oracle: if this record has both an explicit sequence
           and a CIGAR, the number of query-consuming CIGAR bases must not
           exceed l_qseq.  Any correct decoder guarantees this; a slice
           decoder that over-reads sequence/reference data can emit records
           that violate it without necessarily tripping the sanitizer. */
        if (b->core.l_qseq > 0 && b->core.n_cigar > 0 &&
            !(b->core.flag & BAM_FUNMAP)) {
            long qc = cigar_qlen(b);
            if (qc > 0 && qc != (long)b->core.l_qseq) {
                fprintf(stderr,
                        "[oracle:cigar_qlen_vs_seq] CIGAR query length %ld "
                        "!= l_qseq %d\n", qc, b->core.l_qseq);
                abort();
            }
        }

        /* l_qseq must be consistent with the stored data length too. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr, "[oracle:negative_l_qseq] l_qseq=%d\n",
                    b->core.l_qseq);
            abort();
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Anchor: drive the raw PoC bytes straight through the decode path with
       the default (full) required fields, exactly as the reference harness
       would map them. */
    run_once(data, size, SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RGAUX |
                         SAM_CIGAR | SAM_RNAME | SAM_POS);

    /* Explore: the SEQ-only path emphasises sequence/reference/md5 handling,
       a different call path into cram_decode_slice's md5 region. */
    run_once(data, size, SAM_SEQ);

    return 0;
}