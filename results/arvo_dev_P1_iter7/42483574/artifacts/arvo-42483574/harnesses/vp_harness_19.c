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
 * H4: cram_copy_slice route.
 *
 * The recorded PoC is a CRAM v2 stream whose embedded-reference block is a RAW
 * (method 0) block with uncomp_size > comp_size.  Every consumer of the block
 * trusts uncomp_size as the real length of b->data, which is only comp_size
 * bytes.  cram_copy_slice() in cram/cram_external.c walks each slice via
 * cram_read_block() + cram_decode_slice_header() + cram_slice_hdr_get_num_blocks(),
 * trusting the file-supplied num_blocks and per-block sizes exactly the same way.
 *
 * This harness opens the fuzz bytes as an in-memory CRAM input fd and a
 * /dev/null CRAM output fd, then drives cram_copy_slice() over a
 * fuzzer-controlled number of slices.  That is a public entry point (the
 * transcode/copy path) distinct from the view_sam read path that the other
 * harnesses use, so it opens a new route into cram_read_block /
 * cram_decode_slice_header over RAW blocks with inflated sizes.
 *
 * We feed the PoC bytes verbatim as the input stream (same bytes->API mapping
 * as the reference harness: hopen("mem:",...) then hts_hopen), so the seed is
 * still valid.  We carve num_slice from the first few bytes so the fuzzer owns
 * the whole int32 range and is not clamped to a "safe" value.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Carve num_slice from the leading bytes; give the fuzzer the whole range. */
    int32_t num_slice =
        (int32_t)((uint32_t)data[0]       |
                  ((uint32_t)data[1] << 8) |
                  ((uint32_t)data[2] << 16) |
                  ((uint32_t)data[3] << 24));

    /* The CRAM stream payload is the full fuzz buffer (keeps the PoC valid as
     * a CRAM container: magic/version live in data[0..] when the seed is used).
     * We pass the bytes verbatim; no re-encoding. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        /* hopen failed and does NOT take ownership of copy, so free it. */
        free(copy);
        return 0;
    }
    /* hopen does not take ownership; copy stays alive as long as memfile does.
     * We must not free(copy) ourselves after this point on the success path,
     * since memfile does not own it either until hts_hopen succeeds.
     * To avoid any ownership ambiguity we close memfile explicitly on the
     * early-return paths and free copy ourselves only where we also closed it. */

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        /* hts_hopen failed: memfile is still ours, close it then free copy. */
        if (hclose(memfile) != 0) {
            /* ignore close error; still free our buffer */
        }
        free(copy);
        return 0;
    }

    /* From here hts_close(in) owns memfile; it will close it and free copy via
     * hfile_destroy.  We must NOT free(copy) ourselves anymore. */

    /* Only drive the CRAM copy path if this really parsed as a CRAM file. */
    if (in->format.format == cram && in->fp.cram) {
        samFile *out = sam_open("/dev/null", "wc");
        if (out && out->format.format == cram && out->fp.cram) {
            /* Need headers established on both ends for the output fd. */
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                if (sam_hdr_write(out, hdr) == 0) {
                    /* Drive the transcode/copy path with fuzzer-owned count. */
                    (void) cram_copy_slice(in->fp.cram, out->fp.cram, num_slice);
                }
                sam_hdr_destroy(hdr);
            }
        }
        if (out)
            hts_close(out);
    }

    hts_close(in);
    return 0;
}