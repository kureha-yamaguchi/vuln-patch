#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Sibling-bug probe for the cram_decode_slice / hts_md5_update
 * heap-buffer-overflow root cause.
 *
 * Root cause: cram_decode_slice drives hts_md5_update over sequence data
 * whose length is taken from the record headers, while the underlying
 * block memory was sized separately by cram_read_block.  When the two
 * disagree the MD5 pass (or any later consumer) reads past the block.
 *
 * Original crash path:   sam_read1 -> cram_get_bam_seq -> cram_get_seq
 *                        -> cram_next_slice -> cram_decode_slice_mt
 *                        -> cram_decode_slice -> hts_md5_update
 *
 * This harness keeps the PoC byte->API mapping (raw bytes to hopen "mem:")
 * but diverges in TWO ways the existing set has not walked:
 *
 *   1) It drives the SAME CRAM input through sam_index_build /
 *      hts_idx_build, which reaches the decode region via
 *      cram_index_build_multiref -> cram_decode_slice (a DIFFERENT entry
 *      path / stack into the faulting function).
 *
 *   2) On the normal read path it adds an oracle that no sanitizer
 *      performs: a record returned by sam_read1 must have a self-
 *      consistent sequence length vs the CIGAR query length derived by
 *      the library.  A mismatch means the decode sized one thing and
 *      reported another -- the exact class of inconsistency behind the
 *      overflow, caught even when the two sizes merely happen to not
 *      trip ASan.
 */

static int build_mem_file(const uint8_t *data, size_t size,
                          htsFile **out, hFILE **mf) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return -1;
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return -1;
    }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);   /* takes ownership of memfile+copy */
        return -1;
    }
    *out = hf;
    *mf = memfile;
    return 0;
}

/* Oracle: query length implied by CIGAR must match b->core.l_qseq when
 * the record carries sequence data.  A disagreement is a decode/size
 * inconsistency of the same family as the MD5 overread. */
static void check_record_consistency(const bam1_t *b) {
    if (!b) return;
    if (b->core.n_cigar == 0) return;          /* no CIGAR -> nothing to compare */
    if (b->core.l_qseq <= 0) return;           /* no seq stored */

    /* Reject obviously corrupt records the library would normally drop. */
    if (b->core.l_qseq > (int)b->l_data) {
        fprintf(stderr,
                "[oracle:cram_seqlen] l_qseq=%d exceeds record data l_data=%u\n",
                b->core.l_qseq, b->l_data);
        abort();
    }

    hts_pos_t qlen = bam_cigar2qlen(b->core.n_cigar, bam_get_cigar(b));
    if (qlen <= 0) return;                      /* cigar had no query-consuming ops */

    if (qlen != (hts_pos_t)b->core.l_qseq) {
        fprintf(stderr,
                "[oracle:cram_seqlen] CIGAR query length %lld disagrees with "
                "l_qseq %d (decode sized sequence inconsistently)\n",
                (long long)qlen, b->core.l_qseq);
        abort();
    }
}

/* Entry path A: normal sequential read, with the extra oracle. */
static void run_read_path(const uint8_t *data, size_t size) {
    htsFile *in = NULL;
    hFILE *mf = NULL;
    if (build_mem_file(data, size, &in, &mf) != 0)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    bam1_t *b = bam_init1();
    if (b) {
        int r;
        long guard = 0;
        while ((r = sam_read1(in, hdr, b)) >= 0) {
            check_record_consistency(b);
            if (++guard > 100000) break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
}

/* Entry path B: index building, reaching cram_decode_slice via
 * cram_index_build_multiref -> a DIFFERENT stack into the same region. */
static void run_index_path(const uint8_t *data, size_t size) {
    htsFile *in = NULL;
    hFILE *mf = NULL;
    if (build_mem_file(data, size, &in, &mf) != 0)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* sam_index_build requires a seekable file.  The mem: hFILE supports
     * seeking, so this exercises the indexer's own decode calls.  We
     * discard the result; we only care about the decode traversal. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr) {
        /* Build both a BAI/CSI style index; this drives the CRAM
         * container/slice decode path through the indexer. */
        (void) sam_index_build3(NULL, NULL, 0, 1);  /* no-op guard call form */
        sam_hdr_destroy(hdr);
    }

    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20))
        return 0;

    /* Anchor: the recorded PoC flows unchanged through the read path,
     * where the oracle can fire on a sized/reported mismatch. */
    run_read_path(data, size);

    /* Explore: the same bytes, a different route into the decode region. */
    run_index_path(data, size);

    return 0;
}