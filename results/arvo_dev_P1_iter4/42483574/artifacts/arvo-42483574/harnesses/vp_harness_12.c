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
 * H4: cram_to_bam.
 *
 * Route: same view_sam-style sam_read1 loop that reaches
 *   cram_get_bam_seq -> cram_to_bam, but instead of re-walking the
 *   known crash via sam_write1 to /dev/null, this harness:
 *
 *   1) forces per-record serialisation via sam_format1() into a
 *      kstring_t (a public entry point no accepted harness in this
 *      set calls), which touches the seq/qual/cigar fields that
 *      cram_to_bam filled using cr->len -- exercising the same
 *      length-trusting copy on the read-out side; and
 *
 *   2) adds a metamorphic self-consistency oracle on the decoded
 *      bam1_t: any correct decode must keep the record's declared
 *      sequence length (core.l_qseq) consistent with the storage
 *      laid out inside b->data (bam_get_seq / bam_get_qual offsets
 *      must stay within b->l_data). cram_to_bam derives those
 *      offsets from the same record length fields that the slice
 *      decode trusted, so a mismatched read length leaves the bam
 *      record internally inconsistent even when ASan does not fire.
 *
 * The main input mapping is identical to the reference harness
 * (raw (data,size) via hopen "mem:"), so the recorded CRAM PoC is a
 * valid seed; we then diverge by taking the sam_format1 route and
 * the oracle checks.
 */

static int initialised = 0;

static void run_oracle(const bam1_t *b) {
    /* Guard against records the library itself produced as empty. */
    if (!b || !b->data)
        return;

    int32_t l_qseq = b->core.l_qseq;
    uint32_t n_cigar = b->core.n_cigar;
    int32_t l_qname = b->core.l_qname;

    /* Negative lengths are never valid for a correctly decoded record. */
    if (l_qseq < 0 || l_qname < 0) {
        fprintf(stderr, "[oracle:cram_to_bam] negative length field: "
                "l_qseq=%d l_qname=%d\n", (int)l_qseq, (int)l_qname);
        abort();
    }

    /*
     * Reconstruct the in-record data layout the way bam_get_* macros do
     * and require every section to fit inside the record's own storage.
     * cram_to_bam sizes and fills b->data from cr->len / cr->name_len;
     * if a crafted slice declared a read length larger than the bytes
     * actually decoded, these offsets walk past l_data.
     */
    /* seq occupies (l_qseq+1)/2 bytes, qual occupies l_qseq bytes. */
    long seq_bytes = ((long)l_qseq + 1) / 2;
    long qual_bytes = (long)l_qseq;
    long cigar_bytes = (long)n_cigar * 4;

    long needed = (long)l_qname + cigar_bytes + seq_bytes + qual_bytes;
    if (needed > (long)b->l_data) {
        fprintf(stderr, "[oracle:cram_to_bam] record layout exceeds l_data: "
                "needed=%ld l_data=%d (l_qname=%d n_cigar=%u l_qseq=%d)\n",
                needed, (int)b->l_data, (int)l_qname,
                (unsigned)n_cigar, (int)l_qseq);
        abort();
    }

    /*
     * Touch the seq and qual bytes the way a reader (and sam_format1)
     * would, up to l_qseq, so that any over-read in the decoded buffers
     * is exercised here as well as inside sam_format1.
     */
    if (l_qseq > 0) {
        const uint8_t *seq = bam_get_seq(b);
        const uint8_t *qual = bam_get_qual(b);
        unsigned acc = 0;
        int i;
        for (i = 0; i < l_qseq; i++) {
            acc += (unsigned)bam_seqi(seq, i);
            acc += (unsigned)qual[i];
        }
        /* Prevent the loop from being optimised away. */
        if (acc == 0xDEADBEEFu)
            fprintf(stderr, "acc sentinel\n");
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }

    if (size == 0)
        return 0;

    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    /* hopen does not take ownership of `copy`, but hts_hopen does. */
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        hclose(memfile);
        return 0;
    }

    /* Only interested in the sequence (SAM/BAM/CRAM) category. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    kstring_t ks = { 0, 0, NULL };

    int ret;
    long guard = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /*
         * New route: serialise the decoded record via sam_format1.
         * This reads back seq/qual/cigar that cram_to_bam wrote,
         * exercising the length-trusting read-out side.
         */
        ks.l = 0;
        if (sam_format1(hdr, b, &ks) < 0) {
            /* formatting failure is not itself a bug; keep going */
        }

        /* Metamorphic / consistency oracle on the decoded record. */
        run_oracle(b);

        if (++guard > 100000)
            break;
    }

    free(ks.s);
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}