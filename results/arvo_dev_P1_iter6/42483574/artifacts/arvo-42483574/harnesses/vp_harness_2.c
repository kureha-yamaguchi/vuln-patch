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
 * H3: cram_index_build_multiref
 *
 * Route: open the fuzzed CRAM via the in-memory hFILE API (same bytes-to-API
 * mapping as the reference harness: raw (data,size) handed to hopen("mem:")),
 * then drive the index-build path with the public sam_index_build().
 *
 * sam_index_build() -> (cram) cram_index_build() walks every slice and, for
 * multi-reference slices (hdr->ref_seq_id == -2), calls
 * cram_index_build_multiref() -> cram_decode_slice(), which performs the same
 * span-derived reference read + md5_update that overran in the recorded PoC,
 * but reached through a caller chain that no existing harness touches
 * (cram_next_slice / cram_get_seq are NOT on this path).
 *
 * The fuzzer owns the slice header's ref_seq_id/start/span fields via mutation
 * of the CRAM body, so a crafted multiref slice drives the same assumption
 * violation through the index-build dialect.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: raw bytes, no
       re-encoding, no length prefix. hopen does not take ownership of copy. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        free(copy);
        return 0;
    }

    /* Only pursue the CRAM/SAM/BAM sequence path; the index-build path is
       meaningful only for sequence data. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        free(copy);
        return 0;
    }

    /* The header must be read before index building; this also forces the
       CRAM container/compression header to be parsed. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        free(copy);
        return 0;
    }

    /*
     * NEW ROUTE: build an index.  For CRAM this dispatches through
     * cram_index_build() -> cram_index_slice() -> cram_index_build_multiref()
     * -> cram_decode_slice() for any slice carrying ref_seq_id == -2, re-running
     * the unvalidated span-derived reference read / md5_update on data that was
     * never range-checked against the allocated block size.
     *
     * We vary min_shift from the fuzz bytes so both the classic .crai (CRAM)
     * and the CSI-style (min_shift > 0) dispatch paths get exercised across
     * mutations.  sam_index_build writes to an output path; CRAM indexing is
     * driven by the input container walk regardless, which is where the
     * vulnerable decode lives.
     */
    int min_shift = (data[0] & 1) ? 0 : (14 + (data[1] & 7));

    /* Use a throwaway output path.  On OSS-Fuzz /tmp is writable; the index
       walk over the CRAM container is what matters, not the output file. */
    (void) sam_index_build3(in, "/tmp/hts_fuzz_idx", NULL, min_shift, 1);

    sam_hdr_destroy(hdr);
    hts_close(in);
    free(copy);

    /* Clean up any index artefacts so repeated runs stay fast/clean. */
    unlink("/tmp/hts_fuzz_idx");
    unlink("/tmp/hts_fuzz_idx.crai");
    unlink("/tmp/hts_fuzz_idx.csi");

    return 0;
}