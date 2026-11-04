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
 * H4: drive the cram copy/transcode path (cram_copy_slice) rather than the
 * sam_read1 reader path. cram_copy_slice() reads a slice header block, then
 * trusts cram_slice_hdr_get_num_blocks() and reads that many blocks via
 * cram_read_block(). cram_read_block() allocates comp_size bytes but stores a
 * separately-read uncomp_size without validating uncomp_size==comp_size for RAW
 * (method 0) blocks. This is a different public API than view_sam/sam_read1,
 * so it exercises a route no accepted harness takes.
 *
 * The recorded PoC is a whole CRAM file ("CRAM\2\0...") shaped for the reader
 * harness. We reuse the same bytes-to-API mapping (hopen "mem:" + hts_hopen),
 * then divert into the cram transcode/copy entry points, so the PoC remains a
 * valid seed and mutations drive num_slice / per-block sizes.
 */

static void copy_path(htsFile *in) {
    if (!in)
        return;
    if (in->format.format != cram)
        return;

    cram_fd *cin = in->fp.cram;
    if (!cin)
        return;

    /* Open a scratch output cram fd to receive copied blocks. */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out)
        return;
    if (out->format.format != cram) {
        hts_close(out);
        return;
    }
    cram_fd *cout = out->fp.cram;
    if (!cout) {
        hts_close(out);
        return;
    }

    /* Read the input container so that header/version state is primed and the
     * next reads land on slice header + data blocks. */
    cram_container *c = cram_read_container(cin);
    if (c) {
        /* The container header block (compression header) must be consumed
         * before slice blocks in the normal layout. Read it if present. */
        cram_block *chdr = cram_read_block(cin);

        /* num_slice is file/fuzzer controlled: use the container's declared
         * slice count, which is exactly the trust boundary cram_copy_slice
         * walks. If unavailable, fall back to a small count. */
        int32_t num_slice = cram_container_get_num_blocks(c);
        if (num_slice < 0)
            num_slice = 0;
        /* Clamp only against absurd loop counts to keep exec fast; still give
         * the fuzzer a wide range that includes mismatched values. */
        if (num_slice > 1024)
            num_slice = 1024;

        /* Drive the copy path: this reads a slice header, then num_blocks
         * data blocks via cram_read_block(), trusting file sizes. */
        (void) cram_copy_slice(cin, cout, num_slice);

        if (chdr)
            cram_free_block(chdr);
        cram_free_container(c);
    }

    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: in-memory file,
     * no re-encoding, no length prefix. */
    uint8_t *copy = malloc(size);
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
        return 0;
    }

    if (in->format.category == sequence_data && in->format.format == cram) {
        copy_path(in);
    }

    hts_close(in);
    return 0;
}