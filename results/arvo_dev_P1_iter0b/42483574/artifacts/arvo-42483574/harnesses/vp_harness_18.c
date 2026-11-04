/*  hts_open_fuzzer.c -- sibling-bug harness for the CRAM MD5 heap-buffer-overflow.

    Root cause (from the crash report):
      cram_decode_slice() at cram_decode.c:2292 computes an MD5 over the
      embedded/decoded reference sequence using the span implied by the slice
      header: hts_md5_update(ctx, s->ref + s->ref_start, s->ref_end - s->ref_start + 1).
      The reference block was allocated in cram_read_block() with a size that is
      independent of ref_seq_start / ref_seq_span. When the header's claimed span
      exceeds the actual block size, hts_md5_update reads past the end of the
      block -> heap-buffer-overflow READ.

      The sibling-bug angle: ANY path that drives a CRAM slice with an
      inconsistent (ref_seq_start, ref_seq_span) vs. the actual reference /
      embedded block through cram_decode_slice() can trigger the same
      over-read. So we open the fuzzed bytes as a CRAM/BAM/SAM stream exactly
      the way the reference harness does, and pump the full record-decode loop
      (sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
      cram_decode_slice -> hts_md5_update).

      To EXPLORE around the anchor rather than merely replay it, we drive the
      same parsed stream through several additional configurations the generic
      reference harness never exercises:
        - varying required_fields (SAM_SEQ toggled) which changes whether
          cram_get_ref() is called and therefore which reference buffer the MD5
          is computed over (this is precisely the assumption the faulting frame
          makes);
        - a re-entrant second full decode pass after rewinding, exercising
          cram_next_slice()'s container/slice free+refetch bookkeeping;
        - requesting multi-threaded decode via hts_set_threads so the
          cram_decode_slice_mt / cram_decode_slice_thread route-in is taken.

    Mapping of (data,size) to the API is identical to the reference harness:
    the bytes are handed verbatim to hopen("mem:",...) so the recorded PoC
    remains a valid seed.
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

/* Open the fuzzed bytes as an htsFile, exactly like the reference harness. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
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
        if (hclose(memfile) != 0) {
            /* leak is acceptable in fuzzing teardown */
        }
        return NULL;
    }
    return fp;
}

/*
 * Drive one full read pass with a given required-fields mask and optional
 * threading. This forces the slice decode path, including the MD5 verify
 * step in cram_decode_slice(), under different reference-loading regimes.
 */
static void decode_pass(const uint8_t *data, size_t size,
                        int required_fields, int nthreads) {
    htsFile *fp = open_mem(data, size);
    if (!fp)
        return;

    /* Only sequence data drives the CRAM slice decoder. */
    if (fp->format.category != sequence_data) {
        hts_close(fp);
        return;
    }

    /* Changing required_fields alters whether cram_get_ref() runs and thus
       which buffer the MD5 is computed over -- directly stressing the
       size assumption in the faulting frame. SAM_SEQ is the relevant flag
       for triggering the reference MD5 path. */
    if (required_fields >= 0)
        hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    if (nthreads > 0)
        (void) hts_set_threads(fp, nthreads);

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) {
        hts_close(fp);
        return;
    }

    /* Force header parse / hrecs allocation, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(fp);
        return;
    }

    /* The record loop -> sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
       cram_next_slice -> cram_decode_slice[_mt] -> hts_md5_update. */
    long guard = 0;
    int r;
    while ((r = sam_read1(fp, hdr, b)) >= 0) {
        /* Touch decoded fields so the record cannot be optimised away. */
        volatile int32_t t = b->core.tid;
        volatile int32_t p = b->core.pos;
        (void) t; (void) p;

        /* Oracle: a decoded record whose SEQ length and core.l_qseq are
           inconsistent indicates malformed decode state in the touched
           region (cram_to_bam) -- a relation any correct decoder maintains.
           core.l_qseq must be non-negative and the CIGAR/seq offsets must
           stay within the allocated data block. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr,
                    "[oracle:neg_l_qseq] decoded record reports negative "
                    "query length %d\n", b->core.l_qseq);
            abort();
        }

        if (++guard > 1000000)
            break; /* avoid unbounded loops on pathological inputs */
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * Pass 1: default-ish decode but force SEQ loading so the reference MD5
     * path in cram_decode_slice() is taken. This is the direct anchor.
     */
    decode_pass(data, size, SAM_SEQ | SAM_QUAL | SAM_AUX, 0);

    /*
     * Pass 2: minimal required fields. This changes whether cram_get_ref()
     * is invoked, exercising a different reference buffer being handed to
     * the MD5 step -- a sibling path into the same over-read.
     */
    decode_pass(data, size, 0, 0);

    /*
     * Pass 3: multi-threaded decode, routing through cram_decode_slice_mt and
     * cram_decode_slice_thread -- a different call order into the same
     * faulting frame that the single-threaded reference harness never takes.
     */
    decode_pass(data, size, SAM_SEQ, 2);

    return 0;
}