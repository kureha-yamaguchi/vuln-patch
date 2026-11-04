/*  Sibling-bug harness for the CRAM MD5 heap-buffer-overflow in
    cram_decode_slice -> hts_md5_update.

    Root cause: cram_decode_slice computes an MD5 over the reference
    sequence region [s->ref_start, s->ref_end] (an embedded or external
    reference block) without re-validating that span against the actual
    size of the block that was read in cram_read_slice / cram_read_block.
    The PoC supplies a slice header whose ref_seq_start / ref_seq_span
    describe more bytes than the embedded/external reference block holds,
    so hts_md5_update reads past the heap allocation.

    The reference harness drives bytes generically via hts_open + sam_read1.
    This harness keeps the EXACT bytes->API mapping (hopen "mem:", hts_hopen,
    sam_read1 loop), so the recorded PoC is a valid seed, but it diverges by:
      - forcing the CRAM required-fields to include SEQ/QUAL/etc so the
        reference/MD5 path in cram_decode_slice is actually exercised;
      - re-reading the SAME input a second time through an independent
        htsFile with a different decode configuration, to probe the
        slice-decode / reference-span path along a second call order;
      - adding a metamorphic oracle: decoding the same CRAM twice with
        identical settings must yield the same number of records; a
        divergence (that is not an error on one side only) indicates
        state corruption in the slice decode path.

    We never re-implement the API and never hard-code PoC bytes. */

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

/* Decode a (data,size) buffer as if it were a file, using the same
   bytes->API mapping as the reference harness.  Returns the number of
   records successfully read, or -1 if the file could not be opened as a
   sequence file, or -2 if a hard read error occurred. */
static long decode_seq_count(const uint8_t *data, size_t size,
                             unsigned required_fields) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return -1;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return -1;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return -1;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    /* Steer the CRAM decoder into the reference/MD5 verification path by
       requesting the relevant fields.  This is a public knob and does not
       re-encode the input. */
    if (in->format.format == cram) {
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);
        /* Single-threaded: keep fd->pool NULL so cram_decode_slice_mt
           falls straight into cram_decode_slice (the crash frame). */
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return -1;
    }

    /* Force header parsing, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return -1;
    }

    long count = 0;
    long hard_error = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        count++;
        if (count > (1L << 20))   /* avoid pathological loops */
            break;
    }
    if (r < -1)
        hard_error = 1;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);

    return hard_error ? -2 : count;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Primary pass: anchor on the PoC's bytes->API mapping, but request
       the full set of fields so the reference/MD5 span is computed. */
    long c1 = decode_seq_count(data, size,
                               SAM_SEQ | SAM_QUAL | SAM_AUX |
                               SAM_RNAME | SAM_POS | SAM_CIGAR);

    /* Second pass: identical configuration, independent file handle.
       Metamorphic relation: decoding the same immutable input twice with
       the same settings must agree on record count (both success) or both
       fail.  A mismatch that is not simply "one side hit a read error"
       means the slice-decode path left or consumed state inconsistently. */
    long c2 = decode_seq_count(data, size,
                               SAM_SEQ | SAM_QUAL | SAM_AUX |
                               SAM_RNAME | SAM_POS | SAM_CIGAR);

    if (c1 >= 0 && c2 >= 0 && c1 != c2) {
        fprintf(stderr,
                "[oracle:cram_decode_determinism] identical input decoded to "
                "differing record counts: %ld vs %ld\n", c1, c2);
        abort();
    }

    /* Third pass: minimal required fields.  This takes a DIFFERENT path
       through cram_decode_slice (reference may be skipped when SAM_SEQ is
       not requested), exercising a sibling entry condition into the same
       touched region. */
    (void) decode_seq_count(data, size, 0);

    return 0;
}