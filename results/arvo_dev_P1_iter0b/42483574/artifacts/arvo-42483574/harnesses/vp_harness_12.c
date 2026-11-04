#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * Sibling-bug harness for the cram_decode_slice -> hts_md5_update
 * heap-buffer-overflow.
 *
 * Root cause: cram_decode_slice trusts slice-header derived sizes
 * (ref_seq_span, num_records, external block sizes) when feeding data to
 * hts_md5_update / when decoding records, without cross-checking against
 * the actual allocated block in cram_read_block.  The original crash was
 * found single-threaded via the generic reference harness.
 *
 * To add NEW evidence we drive the SAME CRAM input through a DIFFERENT
 * call sequence of the same region:
 *   - enable a thread pool on the htsFile so sam_read1 -> cram_get_bam_seq
 *     -> cram_next_slice reaches cram_decode_slice_MT (the multithreaded
 *     dispatch frame, cram_decode_slice_thread), a path the single-threaded
 *     reference harness never walks (fd->pool==NULL there).
 *   - additionally request indexing (sam_index route) and vary required
 *     fields so cram_get_ref / cram_decode_seq take different branches.
 *
 * Plus a metamorphic/consistency oracle: the number of records we are able
 * to iterate out of a container via sam_read1 must never exceed the sum of
 * the per-slice num_records the decoder itself used to size its buffers.
 * We can't read internals from here, but we CAN check a weaker invariant
 * that no correct implementation violates: two independent full reads of the
 * exact same bytes must yield the same record count.  A mismatch means the
 * decoder's behaviour depends on uninitialised/over-read state -> sibling.
 */

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return NULL;
    if (size) memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);
        return NULL;
    }
    return hf;
}

/* Count records read, optionally with a thread pool attached and a chosen
 * required-fields mask.  Returns number of records read, or -1 on open/parse
 * setup failure. */
static long long read_all_records(const uint8_t *data, size_t size,
                                  htsThreadPool *tp,
                                  int required_fields) {
    htsFile *in = open_mem(data, size);
    if (!in)
        return -1;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    if (tp)
        hts_set_opt(in, HTS_OPT_THREAD_POOL, tp);

    /* Restrict/relax decoded fields to steer cram_decode_seq / cram_get_ref
     * branch selection inside the vulnerable region. */
    if (required_fields)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return -1;
    }

    /* Force header materialisation (same as reference harness). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return -1;
    }

    long long n = 0;
    int r;
    /* Cap iterations: a corrupt record-count could otherwise loop long,
     * but we still want enough to drive multiple slices/containers. */
    while (n < 1000000 && (r = sam_read1(in, hdr, b)) >= 0) {
        n++;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Build a real thread pool so the multithreaded decode path is taken:
     * cram_next_slice -> cram_decode_slice_mt -> hts_tpool_dispatch2 ->
     * cram_decode_slice_thread -> cram_decode_slice.  This is a DIFFERENT
     * stack into the faulting md5/update region than the single-threaded
     * reference harness. */
    htsThreadPool tp = { NULL, 0 };
    tp.pool = hts_tpool_init(2);

    /* Pass A: multithreaded, full fields (drives md5 + ref paths). */
    long long nA = read_all_records(data, size,
                                    tp.pool ? &tp : NULL,
                                    SAM_SEQ | SAM_QUAL | SAM_AUX |
                                    SAM_RNAME | SAM_POS | SAM_CIGAR);

    /* Pass B: single-threaded, SEQ-only required fields.  Same input bytes,
     * different decode configuration.  A correct decoder must agree with
     * pass A on how many records the file contains (field selection changes
     * what is filled in, not how many records exist). */
    long long nB = read_all_records(data, size, NULL, SAM_SEQ);

    /* Oracle: determinism / configuration-independence of record count.
     * If both passes parsed the file far enough to produce records, the
     * counts must match.  A divergence means the number of records the
     * decoder yields depends on decode configuration or on over-read /
     * uninitialised state in the slice decoder -- a sibling symptom of the
     * same "trusts header sizes without bounds" root cause, surfaced without
     * a sanitizer trap. */
    if (nA >= 0 && nB >= 0 && nA != nB) {
        fprintf(stderr,
                "[oracle:cram_record_count_divergence] "
                "mt/full=%lld st/seqonly=%lld for same input\n",
                nA, nB);
        if (tp.pool) hts_tpool_destroy(tp.pool);
        abort();
    }

    if (tp.pool)
        hts_tpool_destroy(tp.pool);

    return 0;
}