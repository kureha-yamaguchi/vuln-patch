#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * H7: route into the CRAM slice-reading region via the public
 * cram_copy_slice() transcode API.
 *
 * cram_copy_slice(in, out, num_slice) loops num_slice times, each time:
 *   - cram_read_block(in)              (reads slice header block)
 *   - cram_decode_slice_header(in,blk) (parses ref_seq_start/span/num_blocks)
 *   - cram_slice_hdr_get_num_blocks(hdr) -> num_blocks
 *   - loops num_blocks times: cram_read_block(in)   <-- same cram_read_block
 *     path, same trust-the-count-from-file assumption as the crash's
 *     cram_read_slice/cram_read_block allocation site.
 *
 * We carve num_slice from the fuzz bytes and hand libFuzzer the full range,
 * so num_slice / in-file num_blocks drive the reading loop over blocks whose
 * declared sizes come straight from the (mutated) file.
 *
 * To avoid harness-self-crashes we:
 *   - open the fuzzed stream as a real CRAM input via hts_hopen (same
 *     bytes->API mapping the reference harness uses, so the PoC stays valid);
 *   - only proceed if the detected format is actually CRAM;
 *   - build a real, writable in-memory CRAM output with a valid header
 *     before calling cram_copy_slice;
 *   - never free/close what the library still owns.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve the controlling field explicitly from the first byte.
     * Give the fuzzer the whole signed range via sign-extension so it can
     * reach negative / large num_slice values too (do not clamp to "safe"). */
    int32_t num_slice = (int32_t)(int8_t)data[0];

    /* Remaining bytes are the CRAM payload, passed verbatim to the API. */
    const uint8_t *payload = data;
    size_t payload_len = size;

    /* ---- open the fuzzed bytes as an hts input (same mapping as ref) ---- */
    uint8_t *copy = malloc(payload_len ? payload_len : 1);
    if (!copy)
        return 0;
    if (payload_len)
        memcpy(copy, payload, payload_len);

    hFILE *memfile = hopen("mem:", "rb:", copy, payload_len);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in_hts = hts_hopen(memfile, "data", "rb");
    if (!in_hts) {
        hclose(memfile);   /* hts_hopen failed, we still own memfile */
        return 0;
    }

    /* Only pursue the CRAM transcode route when the input really is CRAM. */
    if (in_hts->format.format != cram) {
        hts_close(in_hts);
        return 0;
    }

    cram_fd *in = in_hts->fp.cram;
    if (!in) {
        hts_close(in_hts);
        return 0;
    }

    /* Grab the parsed CRAM header; this forces container 0 / header parsing. */
    sam_hdr_t *hdr = sam_hdr_read(in_hts);
    if (!hdr) {
        hts_close(in_hts);
        return 0;
    }

    /* ---- build a real writable in-memory CRAM output ---- */
    htsFile *out_hts = hts_open("/dev/null", "wc");
    if (!out_hts) {
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }
    if (out_hts->format.format != cram) {
        hts_close(out_hts);
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }

    cram_fd *out = out_hts->fp.cram;
    if (!out) {
        hts_close(out_hts);
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }

    /* Give the output a valid header so cram_write_block has a container
     * context; cram_set_header2 copies/retains as needed. */
    if (cram_set_header2(out, hdr) != 0) {
        hts_close(out_hts);
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }
    if (cram_write_SAM_hdr(out, hdr) != 0) {
        hts_close(out_hts);
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }

    /* ---- the route of interest: drive the slice/block reading loop ---- *
     * num_slice is fuzzer-controlled (full range); the per-slice num_blocks
     * comes from the in-file slice header.  Both feed cram_read_block, the
     * same allocation path that sized the overflowed reference block in the
     * original crash. */
    (void) cram_copy_slice(in, out, num_slice);

    /* teardown: hts_close owns the cram_fd objects; close output first. */
    hts_close(out_hts);
    sam_hdr_destroy(hdr);
    hts_close(in_hts);

    return 0;
}