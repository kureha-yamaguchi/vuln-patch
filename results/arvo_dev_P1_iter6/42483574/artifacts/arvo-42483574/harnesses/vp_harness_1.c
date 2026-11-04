/*  Sibling-bug harness for H2: cram_decode_slice embedded-reference path.
 *
 *  Root cause: cram_decode_slice sets s->ref = BLOCK_DATA(b) and computes
 *  s->ref_end from the untrusted slice-header fields ref_seq_start/ref_seq_span
 *  before (or inconsistently with) the "embedded reference too small" check.
 *  A span larger than the embedded block's uncomp_size overruns the block when
 *  the MD5 verification path feeds (ref, ref_end-ref_start) to hts_md5_update.
 *
 *  This harness drives the same public entrypoint the reference target uses
 *  (hts_hopen -> sam_read1 loop over a CRAM stream).  The whole fuzz input is
 *  handed to the library verbatim as an in-memory CRAM stream, so the recorded
 *  PoC remains a valid seed and libFuzzer's mutations of the slice-header
 *  ref_base_id / ref_seq_start / ref_seq_span and the embedded block
 *  uncomp_size steer execution into the embedded-reference branch and its
 *  span-vs-uncomp_size boundary.
 *
 *  We keep the byte-to-API mapping identical to the reference harness (raw
 *  bytes in, no re-encoding, no length prefix); we only diverge in forcing the
 *  input to be interpreted as CRAM and in exercising the sam_read1 decode loop
 *  which is what reaches cram_decode_slice.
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* hopen takes a copy's buffer but does not own it; hts_hopen owns the
     * hFILE. Follow the reference harness ownership rules exactly. */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    /* Force CRAM interpretation so mutated inputs stay in the dialect that
     * reaches cram_decode_slice, rather than being re-sniffed as SAM/BAM.
     * If the bytes are not a valid CRAM stream, hts_hopen fails cleanly. */
    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        if (hclose(memfile) != 0) {
            /* nothing owns memfile now; just leak-free bail */
        }
        return 0;
    }

    /* Only pursue the CRAM/sequence path; other categories are handled by
     * sibling harnesses. */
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

    /* Force header parsing, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* The decode loop: each sam_read1 on a CRAM file descends through
     * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_decode_slice_mt -> cram_decode_slice, which is where the embedded
     * reference block pointer + span-derived length are handed to
     * hts_md5_update. Driving all slices keeps us inside that region.
     *
     * Cap iterations so a crafted huge num_records/num_slices cannot turn into
     * an effectively infinite loop and starve the fuzzer. */
    int guard = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++guard > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}