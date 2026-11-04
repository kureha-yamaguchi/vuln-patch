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
 * H7: cram_copy_slice sibling route.
 *
 * cram_copy_slice(in, out, num_slice) loops num_slice times, each time reading
 * a slice block, decoding the slice header, then reading
 * cram_slice_hdr_get_num_blocks(hdr) further blocks via cram_read_block --
 * trusting the file-supplied num_blocks count with no validation against actual
 * stream content, the same "count/length trusted from file" assumption that
 * underlies the MD5-span overflow.
 *
 * We take the most direct new route: open the fuzz bytes as a CRAM cram_fd
 * through the public hts layer, read its SAM/CRAM header (to populate the
 * container/compression state that cram_copy_slice relies on having been
 * primed), carve a num_slice value from the input, and drive cram_copy_slice.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /* The reference-harness byte mapping: pass (data, size) verbatim into an
       in-memory hFILE, no length prefix, no re-encoding. The PoC is a CRAM
       stream ("CRAM\2\0..."), so hts_hopen will classify it as CRAM. */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in_ht = hts_hopen(memfile, "data", "rb");
    if (!in_ht) {
        hclose(memfile);
        return 0;
    }

    /* Only proceed for CRAM inputs -- that's the dialect cram_copy_slice
       expects. Anything else: close and bail. */
    if (in_ht->format.format != cram) {
        hts_close(in_ht);
        return 0;
    }

    cram_fd *in = in_ht->fp.cram;
    if (!in) {
        hts_close(in_ht);
        return 0;
    }

    /* Read the header to prime the CRAM file-descriptor state (SAM header,
       references map, etc.) the way a transcode tool would before copying
       slices. This exercises the header-parse path and leaves `in` positioned
       at the first container. */
    sam_hdr_t *hdr = sam_hdr_read(in_ht);
    if (!hdr) {
        hts_close(in_ht);
        return 0;
    }

    /* Open an in-memory CRAM output to copy slices into. cram_copy_slice writes
       each block it reads straight into `out`. */
    uint8_t *outbuf = malloc(1);
    hFILE *outmem = NULL;
    if (outbuf)
        outmem = hopen("mem:", "wb:", outbuf, (size_t)0);
    if (!outmem) {
        free(outbuf);
        sam_hdr_destroy(hdr);
        hts_close(in_ht);
        return 0;
    }

    htsFile *out_ht = hts_hopen(outmem, "data", "wc");
    if (!out_ht) {
        hclose(outmem);
        sam_hdr_destroy(hdr);
        hts_close(in_ht);
        return 0;
    }
    if (out_ht->format.format != cram) {
        hts_close(out_ht);
        sam_hdr_destroy(hdr);
        hts_close(in_ht);
        return 0;
    }

    cram_fd *out = out_ht->fp.cram;
    if (!out) {
        hts_close(out_ht);
        sam_hdr_destroy(hdr);
        hts_close(in_ht);
        return 0;
    }

    /* Give the output a header so that cram_write_block has somewhere to go. */
    if (sam_hdr_write(out_ht, hdr) != 0) {
        hts_close(out_ht);
        sam_hdr_destroy(hdr);
        hts_close(in_ht);
        return 0;
    }

    /* Carve num_slice from the fuzz bytes. Give libFuzzer the whole range:
       deliberately do NOT clamp this to a "safe" value -- the point of H7 is
       that cram_copy_slice trusts this count and loops reading blocks from the
       stream regardless of how much stream is actually left. */
    int32_t num_slice =
        (int32_t)((uint32_t)data[0]
                  | ((uint32_t)data[1] << 8)
                  | ((uint32_t)data[2] << 16)
                  | ((uint32_t)data[3] << 24));

    /* The NEW ROUTE: cram_copy_slice -- a public CRAM transcode API that no
       accepted harness calls. It walks slice headers and per-slice blocks via
       cram_read_block using the in-file num_blocks count, making the same
       unvalidated-count assumption as the faulting MD5 path. */
    (void) cram_copy_slice(in, out, num_slice);

    hts_close(out_ht);
    sam_hdr_destroy(hdr);
    hts_close(in_ht);
    return 0;
}