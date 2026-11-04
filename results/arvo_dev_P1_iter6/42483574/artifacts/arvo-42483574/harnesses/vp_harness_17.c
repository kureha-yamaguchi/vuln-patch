#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * H5: cram_copy_slice route.
 *
 * cram_copy_slice(in, out, num_slice) iterates num_slice times, each time
 * reading a slice header and then looping cram_slice_hdr_get_num_blocks(hdr)
 * blocks via cram_read_block.  Neither num_slice (which we supply) nor the
 * header's num_blocks (carved from the container bytes by the fuzzer) are
 * validated against the actual number of blocks present, so a crafted count
 * drives reads past the end of available data -- the same "trust the header
 * count/length" assumption that lets cram_decode_slice run md5_update past the
 * reference block.
 *
 * We anchor on the PoC bytes-to-API mapping (open the raw bytes as a CRAM
 * stream via hopen/mem:), but take an entirely different, un-exercised route:
 * the copy/transcode entry cram_copy_slice rather than sam_read1/cram_get_seq.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /*
     * Carve the controlling field for THIS site: num_slice passed to
     * cram_copy_slice.  Give libFuzzer the whole range (do not clamp to a
     * "safe" small value) -- a large num_slice makes cram_copy_slice keep
     * reading slice headers / blocks past the real content.
     */
    int32_t num_slice =
        (int32_t)((uint32_t)data[0]
                  | ((uint32_t)data[1] << 8)
                  | ((uint32_t)data[2] << 16)
                  | ((uint32_t)data[3] << 24));

    /* Open the fuzz bytes as an in-memory CRAM input (same mapping as PoC). */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in_hts = hts_hopen(memfile, "data", "rb");
    if (!in_hts) {
        hclose_abruptly(memfile);
        return 0;
    }

    /* Only proceed for CRAM inputs; other formats are not our route. */
    if (in_hts->format.format != cram) {
        hts_close(in_hts);
        return 0;
    }

    cram_fd *in_cram = in_hts->fp.cram;
    if (!in_cram) {
        hts_close(in_hts);
        return 0;
    }

    /* Force the input header to be parsed before copying slices. */
    sam_hdr_t *hdr = sam_hdr_read(in_hts);
    if (!hdr) {
        hts_close(in_hts);
        return 0;
    }

    /* Open an output CRAM sink to /dev/null for the transcode. */
    htsFile *out_hts = hts_open("/dev/null", "wc");
    if (!out_hts) {
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }

    cram_fd *out_cram = out_hts->fp.cram;
    if (!out_cram) {
        hts_close(out_hts);
        sam_hdr_destroy(hdr);
        hts_close(in_hts);
        return 0;
    }

    /* Give the output a header so writes have somewhere to go. */
    (void) sam_hdr_write(out_hts, hdr);

    /*
     * Drive the copy/transcode route.  cram_copy_slice reads num_slice
     * slice headers from the input, and for each walks num_blocks blocks,
     * where num_blocks comes straight from the (fuzzer-controlled) slice
     * header.  Neither count is bounded against real content.
     */
    (void) cram_copy_slice(in_cram, out_cram, num_slice);

    /* Teardown.  Library owns in_cram/out_cram via the htsFiles. */
    hts_close(out_hts);
    sam_hdr_destroy(hdr);
    hts_close(in_hts);

    return 0;
}