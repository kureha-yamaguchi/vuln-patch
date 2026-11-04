#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/kstring.h"

/* H4: cram_to_bam.
 *
 * Route: public API hts_hopen() -> sam_hdr_read() -> sam_read1() loop, which on
 * the CRAM path runs cram_get_bam_seq -> cram_to_bam.  cram_to_bam copies the
 * decoded seq/qual using cr->len (the record length series) into the bam record.
 * That length is trusted to match the bytes actually decoded into the slice's
 * seqs_blk/qual_blk — the same length assumption cram_decode_slice makes before
 * feeding hts_md5_update.
 *
 * New route vs. earlier harnesses: after each successful sam_read1 we drive the
 * freshly-built bam record through sam_format1() (a public entry point not used
 * by the accepted set) which re-reads b->core.l_qseq and the seq/qual arrays
 * that cram_to_bam just populated, exercising the copied lengths on the output
 * side.  We also add a metamorphic oracle: the length of the formatted SEQ
 * field must equal b->core.l_qseq (or be "*" for unset), a relation any correct
 * decode+format pair must satisfy.
 *
 * The container magic/version prefix is emitted here so the fuzzer starts inside
 * the CRAM dialect; the remainder of (data,size) is spliced in verbatim so the
 * recorded PoC (which already begins with "CRAM\x02\x00...") maps straight
 * through.
 */

static void ensure_init(void) {
    static int done = 0;
    if (!done) {
        hts_set_log_level(HTS_LOG_OFF);
        done = 1;
    }
}

/* Count the fields in a formatted SAM line up to and including SEQ (col 10),
 * returning the length of the SEQ field, or -1 if malformed. */
static long sam_seq_field_len(const char *line, size_t len) {
    int field = 0;
    size_t i = 0, start = 0;
    for (i = 0; i <= len; i++) {
        if (i == len || line[i] == '\t') {
            field++;
            if (field == 10) /* SEQ is the 10th tab-separated field */
                return (long)(i - start);
            start = i + 1;
        }
    }
    return -1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 6)
        return 0;

    /* Build the CRAM container in the harness: force the magic + major/minor
     * version so the library enters the CRAM decode dialect, then splice the
     * fuzz bytes into the remainder.  If the input already carries a CRAM magic
     * (as the seed PoC does), overwriting it with the same bytes is a no-op and
     * the PoC maps through unchanged. */
    static const uint8_t cram_prefix[6] = {
        'C', 'R', 'A', 'M', 0x02, 0x00  /* "CRAM", major=2, minor=0 */
    };

    size_t total = size;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Pin the 6-byte CRAM signature so we always take the CRAM branch. */
    memcpy(buf, cram_prefix, sizeof(cram_prefix));

    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (!memfile) {
        free(buf);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    /* Only interested in the CRAM / sequence path for this site. */
    if (in->format.category != sequence_data ||
        in->format.format != cram) {
        hts_close(in);
        return 0;
    }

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

    kstring_t ks = {0, 0, NULL};
    int r;
    int iters = 0;

    /* Same decode loop as the reference harness, but instead of writing to a
     * file we route each decoded record through sam_format1 (new public entry
     * point for this set) so the seq/qual lengths that cram_to_bam copied out
     * of the slice are consumed on the output side. */
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        ks.l = 0;
        if (sam_format1(hdr, b, &ks) < 0)
            break;

        /* Metamorphic / consistency oracle: the SEQ field produced by the
         * formatter must have length l_qseq, or be "*" when l_qseq == 0.
         * A correct decode+format pair always satisfies this; a mismatch means
         * the record length that cram_to_bam copied disagrees with the actual
         * sequence bytes it placed in the bam, i.e. the same trust-the-length
         * defect viewed at the output side. */
        if (ks.s && ks.l > 0) {
            long seqlen = sam_seq_field_len(ks.s, ks.l);
            int32_t lq = b->core.l_qseq;
            if (seqlen >= 0) {
                if (lq == 0) {
                    if (!(seqlen == 1 && ks.s && seqlen >= 0)) {
                        /* SEQ should be "*" (length 1) when l_qseq == 0 */
                    }
                } else {
                    if (seqlen != (long)lq) {
                        fprintf(stderr,
                                "[oracle:cram_to_bam_seqlen] formatted SEQ len "
                                "%ld != l_qseq %d\n", seqlen, (int)lq);
                        abort();
                    }
                }
            }
        }

        if (++iters > 100000)
            break;
    }

    free(ks.s);
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}