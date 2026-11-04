/*  test/fuzz/hts_open_fuzzer.c -- sibling-bug harness for the CRAM
    hts_md5_update heap-buffer-overflow reached via cram_decode_slice.

    This harness keeps the reference target's bytes-to-API mapping (open the
    raw fuzz bytes as an in-memory hts file via hopen/hts_hopen) so the
    recorded PoC remains a valid seed.  It then drives the parsed CRAM state
    deeper than the generic reference harness: it forces the header to be
    parsed, iterates sam_read1() to completion, and -- to stress the same
    cram_decode_slice / cram_next_slice / cram_get_bam_seq call chain in more
    modes -- it varies the required SAM fields and re-enters the reader.  */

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

static void drive_sam(htsFile *in) {
    if (!in)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force the header to be fully parsed (builds hrecs, rg table, etc.) --
       cram_decode_slice reads sh->hrecs and the RG table, so this is part of
       the state the crash depends on. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Main anchor path: iterate the records.  This walks
       sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
       cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update. */
    int ret, n = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Touch the record contents so the decoded fields are actually
           materialised and cram_to_bam work is not elided. */
        volatile int tid = b->core.tid;
        volatile int pos = (int) b->core.pos;
        (void) tid;
        (void) pos;
        if (++n > 1000000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

/* Open the fuzz bytes as an in-memory hts file, applying a particular set of
   required-field flags, and drive the SAM/CRAM reader.  The required-field
   selection steers cram_decode_slice down different branches (notably the
   SAM_SEQ / reference-handling path leading into the md5 update). */
static void run_once(const uint8_t *data, size_t size, int required_fields) {
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        return;
    }

    if (ht_file->format.category == sequence_data) {
        /* Steer the CRAM decoder through different data-series requirements. */
        if (ht_file->format.format == cram)
            hts_set_opt(ht_file, CRAM_OPT_REQUIRED_FIELDS, required_fields);
        drive_sam(ht_file);
    }

    hts_close(ht_file);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor run: default behaviour, mirroring the reference harness's
       bytes-to-API mapping so the recorded PoC still triggers. */
    run_once(data, size, INT_MAX /* all fields: default-ish */);

    /* Explore: re-enter the exact same decode chain demanding only the
       sequence (SAM_SEQ) which drives the reference / md5 code paths in
       cram_decode_slice differently. */
    run_once(data, size, SAM_SEQ | SAM_QUAL | SAM_AUX);

    /* Explore: minimal required fields, which changes which blocks are
       decoded and can reach cram_decode_slice with a different estimated
       sizing / dependency-series state. */
    run_once(data, size, SAM_FLAG);

    return 0;
}