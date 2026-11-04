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
#include "htslib/cram.h"

/*
 * H5: cram_transcode_rg sibling route.
 *
 * Root cause: cram_read_block trusts a file-supplied uncomp_size for a RAW
 * (method 0) block without checking uncomp_size == comp_size.  Consumers then
 * treat uncomp_size as the real length of b->data (allocated to comp_size).
 *
 * cram_transcode_rg (cram/cram_external.c) is a parallel consumer: it reads
 * the compression-header block with cram_read_block, then walks it bounded by
 * cram_block_get_uncomp_size(o_blk) via safe_itf8_get + cp += i32, and finally
 * cram_block_append()s a slice of it.  If uncomp_size overstates the real
 * allocation of a RAW block, that walk/append runs past the buffer.
 *
 * This harness opens the fuzzer bytes as an in-memory CRAM input, reads a
 * container (populating its compression header block from the file), opens an
 * in-memory CRAM output, and drives cram_transcode_rg to walk that block.
 * This is a NEW public route into the region: it exercises cram_transcode_rg,
 * cram_container_get_landmarks and the cram transcode machinery that the
 * view_sam/sam_read1 harnesses never touch.
 *
 * The fuzzer owns the compression-header block bytes and its size fields via
 * the (data,size) buffer, which is spliced in verbatim (same bytes-to-API
 * mapping as the reference harness: raw bytes through hopen/hts_hopen).
 */

static int ensure_cram(htsFile *f) {
    return f && f->format.format == cram;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 26)   /* need at least a CRAM file definition */
        return 0;

    /* ---- Open the fuzz bytes as an in-memory CRAM input (anchor mapping) --- */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "in.cram", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    if (!ensure_cram(in) || in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* Force header parse so cram fd internal state is set up. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* ---- Open an in-memory CRAM output to serve as the transcode target --- */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out || out->format.format != cram) {
        if (out) hts_close(out);
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    cram_fd *cin  = in->fp.cram;
    cram_fd *cout = out->fp.cram;

    /* Read a container from the input.  This reads/sizes blocks via
     * cram_read_block, honouring the file-supplied comp_size/uncomp_size. */
    cram_container *c = cram_read_container(cin);
    if (!c) {
        hts_close(out);
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* Drive the sibling site: cram_transcode_rg reads the compression header
     * block (RAW method, inflated uncomp_size) and walks it bounded by the
     * untrusted uncomp_size.  Single RG as required by the function. */
    int in_rg  = 0;
    int out_rg = 0;
    (void) cram_transcode_rg(cin, cout, c, 1, &in_rg, &out_rg);

    /* cram_transcode_rg consumes a block from cin and builds state tied to c;
     * free the container we own (it does not take ownership of c itself in a
     * way that frees it). */
    cram_free_container(c);

    hts_close(out);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}