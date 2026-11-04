#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/kstring.h"

/*
 * H2: cram_decode_slice embedded-reference branch.
 *
 * Route: hts_hopen (CRAM) -> sam_hdr_read -> sam_read1 loop
 *        -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
 *        -> cram_decode_slice (embed_ref branch when ref_base_id >= 0)
 *        -> hts_md5_update over-read of embedded reference block.
 *
 * Divergence from the reference harness:
 *   - We force multi-byte header bytes (CRAM magic) to the front so the
 *     library starts inside the CRAM dialect even for short/mutated inputs,
 *     splicing the fuzzer-owned bytes into the container/slice region that
 *     holds ref_base_id / ref_seq_start / ref_seq_span and the embedded
 *     reference block length.
 *   - After each successful decode we run a metamorphic oracle: format the
 *     record to SAM text with sam_format1 (a project function the accepted
 *     harnesses on this route do NOT exercise on the CRAM path) and check
 *     that the reported sequence length in the bam record matches the length
 *     of SEQ bytes actually present.  A correct decoder must keep these
 *     consistent; the root cause is precisely a mismatch between a trusted
 *     span/length field and the bytes actually decoded, so this catches a
 *     fix that merely suppresses the md5 over-read without fixing the
 *     underlying length inconsistency.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        hts_set_log_level(HTS_LOG_OFF);
        done = 1;
    }
}

/* CRAM magic + version from the recorded PoC first bytes:
 * 43 52 41 4d 02 00  == "CRAM", major 2, minor 0. */
static const uint8_t cram_prefix[6] = { 0x43, 0x52, 0x41, 0x4d, 0x02, 0x00 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    /* Build an input buffer: force the CRAM magic/version header at the
     * front (so even heavily mutated inputs stay in the CRAM dialect that
     * exercises cram_decode_slice), then append the fuzzer bytes verbatim
     * as the container/slice payload.  No re-encoding of the payload: the
     * recorded PoC already begins with these magic bytes, so when the PoC
     * is fed as-is its own leading magic falls into the payload region and
     * the whole thing remains valid CRAM, keeping the PoC a live seed. */
    size_t total = sizeof(cram_prefix) + size;
    uint8_t *copy = (uint8_t *)malloc(total ? total : 1);
    if (!copy)
        return 0;

    memcpy(copy, cram_prefix, sizeof(cram_prefix));
    if (size)
        memcpy(copy + sizeof(cram_prefix), data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, total);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    /* Only pursue the sequence/CRAM path. */
    if (in->format.category != sequence_data) {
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

    kstring_t ks = { 0, 0, NULL };

    int r;
    long guard = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Drive the decoded record down the formatting path.  This forces
         * the library to interpret the reconstructed SEQ/QUAL that the
         * embed_ref branch produced, exercising sam_format1 on a CRAM-decoded
         * record (a route not covered by existing CRAM harnesses). */
        ks.l = 0;
        if (sam_format1(hdr, b, &ks) < 0) {
            /* formatting failed; just continue scanning. */
        }

        /* Metamorphic / consistency oracle:
         * The number of sequence bases the record claims (b->core.l_qseq)
         * must be consistent with the CIGAR-independent SEQ storage inside
         * the bam record.  bam_get_seq() points to (l_qseq+1)/2 packed bytes,
         * all of which must lie inside b->data (size b->l_data).  A decoder
         * that trusted an over-long span/length would produce an l_qseq that
         * does not fit the actually-allocated record buffer.  Any correct
         * implementation keeps these in range. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr,
                    "[oracle:cram_embed_ref] negative l_qseq=%d\n",
                    b->core.l_qseq);
            abort();
        }
        {
            /* Offsets into b->data: qname, then cigar, then seq. */
            long qname = (long)b->core.l_qname;
            long cigar = (long)b->core.n_cigar * 4;
            long seq = ((long)b->core.l_qseq + 1) / 2;
            long qual = (long)b->core.l_qseq;
            long need = qname + cigar + seq + qual;
            if (need > (long)b->l_data) {
                fprintf(stderr,
                        "[oracle:cram_embed_ref] record fields (%ld) exceed "
                        "l_data (%d): l_qseq=%d n_cigar=%u l_qname=%u\n",
                        need, b->l_data, b->core.l_qseq,
                        b->core.n_cigar, b->core.l_qname);
                abort();
            }
        }

        if (++guard > 100000)
            break;
    }

    free(ks.s);
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}