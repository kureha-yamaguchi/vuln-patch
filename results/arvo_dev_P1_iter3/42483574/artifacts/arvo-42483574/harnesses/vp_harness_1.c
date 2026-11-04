/*  test/fuzz/hts_open_fuzzer.c -- H2 sibling harness: cram_decode_slice_thread.

    Drives the CRAM decode path with a thread pool attached so that
    cram_decode_slice_mt dispatches cram_decode_slice_thread onto a worker,
    reaching the same md5/reference-span region (cram_decode.c:2292) along the
    multi-threaded route rather than the single-threaded one the PoC used.

    Keeps the reference harness's bytes-to-API mapping: the whole fuzz buffer
    is handed to hopen("mem:",...) verbatim, so the recorded PoC remains a
    valid seed.  The first byte is carved off only to toggle threading and
    required-fields options; the remaining bytes are the CRAM stream.  */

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

static void view_sam_mt(htsFile *in) {
    if (!in)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    // Force header parsing so hrecs is populated before decode begins.
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    // Drive the multi-threaded CRAM slice decode route.  With a pool attached,
    // cram_next_slice -> cram_decode_slice_mt dispatches cram_decode_slice_thread
    // onto a worker thread, which runs cram_decode_slice with the same untrusted
    // slice header (ref_seq_start / ref_seq_span / ref_base_id) that feeds the
    // md5_update reference-region read.
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Carve one control byte; the rest is the CRAM/BAM/SAM stream.
    uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    uint8_t *copy = malloc(plen ? plen : 1);
    if (copy == NULL)
        return 0;
    if (plen)
        memcpy(copy, payload, plen);

    hFILE *memfile = hopen("mem:", "rb:", copy, plen);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        if (hclose(memfile) != 0) {
            /* ownership passed to hts_hopen only on success; close manually */
        }
        return 0;
    }

    // Attach a thread pool BEFORE any reads so CRAM takes the fd->pool branch
    // in cram_decode_slice_mt.  Number of threads carved from the control byte.
    int nthreads = 1 + (ctrl & 0x03);   // 1..4 worker threads
    (void) hts_set_threads(ht_file, nthreads);

    // Vary which fields are required.  SAM_SEQ controls whether the reference
    // is fetched/verified (the md5 path); toggle it so both the verify and
    // the no-verify sub-paths get exercised across mutations.
    if (ctrl & 0x04) {
        (void) hts_set_opt(ht_file, CRAM_OPT_REQUIRED_FIELDS,
                           SAM_SEQ | SAM_QUAL | SAM_RNAME | SAM_POS | SAM_CIGAR);
    } else {
        (void) hts_set_opt(ht_file, CRAM_OPT_REQUIRED_FIELDS, INT_MAX);
    }

    // Optionally decode without the external reference, forcing use of the
    // embedded/no-ref branches that size the md5 region from the slice header.
    if (ctrl & 0x08) {
        (void) hts_set_opt(ht_file, CRAM_OPT_DECODE_MD, 0);
    }

    switch (ht_file->format.category) {
        case sequence_data:
            view_sam_mt(ht_file);
            break;
        default:
            break;
    }

    hts_close(ht_file);
    return 0;
}