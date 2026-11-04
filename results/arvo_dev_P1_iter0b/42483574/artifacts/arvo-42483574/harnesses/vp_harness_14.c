/*  hts_open_fuzzer.c -- sibling-bug harness for the CRAM md5/reference
    heap-buffer-overflow originally reported at cram_decode_slice
    (cram/cram_decode.c:2292) -> hts_md5_update.

    Root cause interrogated here: cram_decode_slice computes an MD5 over
    s->ref using s->ref_start / s->ref_end derived from the slice header's
    ref_seq_start / ref_seq_span, but these bounds are not fully validated
    against the actual size of the reference/embedded-reference block that
    was read (cram_read_block / cram_read_slice).  hts_md5_update then reads
    past the end of that block.

    This harness keeps the reference harness's bytes->API mapping (the PoC
    is a raw CRAM stream opened via hopen("mem:",...) + hts_hopen) so the
    recorded seed stays valid.  It then diverges by:
      - enabling SAM_SEQ + MD5 generation (required_fields / honouring the
        md5 code path, which is what drives the faulting hts_md5_update), and
      - driving the full sam_read1 loop both with and without a thread pool
        (single-threaded cram_decode_slice vs cram_decode_slice_mt), two
        different entry paths into the same decode region, and
      - re-reading the same stream twice to exercise re-entrant slice decode.

    A low bit of the input selects the mode so the fuzzer can explore both
    paths while mutating around the anchor PoC.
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

/* Drive one full read loop over a freshly-opened CRAM/SAM/BAM stream.
 * mt != 0 requests a thread pool so the multi-threaded decode path
 * (cram_decode_slice_mt -> cram_decode_slice_thread) is exercised. */
static void drive(const uint8_t *data, size_t size, int want_seq, int mt) {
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
        hclose(memfile);   /* hts_hopen did not take ownership */
        return;
    }

    /* Only sequence formats reach the cram decode region we care about. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    htsThreadPool tp = {NULL, 0};
    if (mt) {
        tp.pool = hts_tpool_init(2);
        if (tp.pool)
            hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    /* Ask the decoder to materialise the sequence, which forces the
     * reference-dependent / md5 code path inside cram_decode_slice. */
    if (want_seq)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, SAM_SEQ | SAM_QUAL | SAM_AUX);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        if (tp.pool)
            hts_tpool_destroy(tp.pool);
        hts_close(in);
        return;
    }

    /* Force header parsing, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b) {
        int ret;
        long guard = 0;
        /* Loop over every record; this is what repeatedly invokes
         * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
         * cram_decode_slice(_mt) -> hts_md5_update. */
        while ((ret = sam_read1(in, hdr, b)) >= 0) {
            /* Touch the decoded record so the sequence/qual buffers that
             * the overflow path populates are actually used. */
            volatile int l = b->core.l_qseq;
            (void)l;
            if (++guard > 100000)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    if (tp.pool)
        hts_tpool_destroy(tp.pool);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the PoC bytes-to-API mapping intact: the whole buffer is the
     * CRAM stream.  We do NOT consume a prefix, so the recorded seed still
     * opens as a valid CRAM file.  Instead we derive exploration mode from
     * cheap, order-independent features of the input so mutations can flip
     * between the single-threaded and multi-threaded decode entry paths. */
    unsigned mode = 0;
    for (size_t i = 0; i < size && i < 8; i++)
        mode ^= data[i];

    int mt = (mode & 1);

    /* Primary pass: honour SEQ so the reference/md5 path is taken, which is
     * exactly the frame set that overflowed. */
    drive(data, size, /*want_seq=*/1, mt);

    /* Secondary pass: flip the thread-pool decision and run again on an
     * independent fresh open of the same bytes.  This exercises the sibling
     * decode entry path (cram_decode_slice vs cram_decode_slice_mt) through
     * the identical slice header, probing whether only one path was
     * hardened against the oversized ref bounds. */
    drive(data, size, /*want_seq=*/1, !mt);

    return 0;
}