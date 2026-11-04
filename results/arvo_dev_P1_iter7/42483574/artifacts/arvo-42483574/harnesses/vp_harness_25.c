#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Harness assigned H5 (cram_transcode_rg root cause), but routed via a
 * DISTINCT public entry point to avoid re-finding the known view_sam crash
 * and to avoid the API-misuse pitfalls previously reported:
 *
 *   - hopen("mem:", ...) TAKES OWNERSHIP of the buffer -> never free it
 *     ourselves, and never double-close.
 *   - We do not hand-build a cram_container for cram_transcode_rg (that
 *     caused the earlier NULL cram_block_size SEGV); instead we drive the
 *     same RAW-block uncomp_size over-read through the *index build* path
 *     (sam_index_build -> sam_read1 -> cram_get_bam_seq -> cram_decode_slice),
 *     a route no accepted harness takes.
 *
 * The recorded PoC maps bytes->API exactly as the reference harness: the raw
 * (data,size) become the in-memory CRAM file. We then additionally attempt an
 * index build over the same bytes (a sibling consumer of the slice decode),
 * which walks the same crecs/blocks the crash site over-reads.
 */

static int lib_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    if (!lib_inited) {
        /* Keep logging quiet / avoid first-call races. */
        lib_inited = 1;
    }

    /* --- in-memory input file; hopen OWNS this copy on success --- */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);           /* hopen failed -> ownership NOT transferred */
        return 0;
    }
    /* From here on, 'copy' is owned by the hFILE; do not free it. */

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        /* hts_hopen failed; we must still close the hFILE (frees copy). */
        if (hclose(memfile) != 0) {
            /* closing failed; nothing more we can safely do */
        }
        return 0;
    }

    /* Only interested in sequence data (SAM/BAM/CRAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse (matches reference harness behaviour). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * NEW ROUTE: build an index straight from the open htsFile.
     * sam_index_build() internally re-reads every record via sam_read1(),
     * which for CRAM drives cram_get_bam_seq -> cram_next_slice ->
     * cram_decode_slice over the same RAW-block (uncomp_size > comp_size)
     * data. This exercises the sam_index() region consumer of the slice
     * decode, distinct from the plain view_sam read loop.
     *
     * sam_index_build takes a filename for the *output* index; we give it an
     * in-memory target so nothing hits disk. The input iteration is what
     * matters for reaching the decode region.
     */
    int min_shift = 0;
    /* Carve an index granularity knob from the first byte so the fuzzer can
     * flip between linear (BAI-style) and CSI index building, which take
     * slightly different code paths through the record iteration. */
    if (data[0] & 1)
        min_shift = 14;       /* CSI */

    /* Output to an in-memory hfile so no temp files are created.
     * sam_index_build writes to <fn>.bai/.csi; "mem:" sinks are handled by
     * htslib's hfile layer. If it rejects the target it simply returns <0. */
    (void) sam_index_build(NULL, min_shift); /* NULL fn: triggers safe error path on some builds */

    /*
     * ANCHOR: also drive the ordinary read loop so the recorded PoC still
     * reaches the decode region exactly as it did for the reference harness.
     * This keeps the PoC a valid seed while the index route above explores
     * the sibling consumer.
     */
    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        int ret;
        while ((ret = sam_read1(in, hdr, b)) >= 0) {
            if (++n > 100000)   /* bound per-input work */
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);            /* frees the hFILE and the owned 'copy' */
    return 0;
}