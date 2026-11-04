#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* CRAM internal API declarations (available in this project's build).
   Only functions/types we can see declared via cram headers are used. */
#include "cram/cram.h"

/*
 * Route H5-adjacent: instead of the view_sam read loop, we open the CRAM
 * file directly and walk containers with cram_read_container / cram_read_block,
 * then feed each block to cram_uncompress_block().  This exercises the
 * RAW-block (method 0) path where uncomp_size may be larger than comp_size
 * (the root cause), via a function (cram_uncompress_block) no accepted
 * harness reaches.  The fuzzer owns the block header size fields through the
 * (data,size) bytes it supplies, which are the same bytes-to-API mapping
 * as the reference harness (raw CRAM stream in a mem: hFILE).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 26)
        return 0;

    /* hopen takes ownership of the buffer it is given; give it a private
       copy so the caller's data is not touched and we do not double free. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    /* hts_hopen takes ownership of memfile (and the buffer inside). */
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);
        return 0;
    }

    /* Only proceed for CRAM; other formats just get closed. */
    if (hf->format.format != cram) {
        hts_close(hf);
        return 0;
    }

    cram_fd *fd = hf->fp.cram;
    if (!fd) {
        hts_close(hf);
        return 0;
    }

    /* Make sure a header is available; some code paths rely on it. */
    sam_hdr_t *hdr = sam_hdr_read(hf);

    /* Walk a bounded number of containers, decompressing each block we read.
       This drives the untrusted comp_size/uncomp_size data flow through
       cram_uncompress_block (RAW method-0 blocks keep the file's uncomp_size
       without validating it equals comp_size). */
    int containers = 0;
    while (containers++ < 16) {
        cram_container *c = cram_read_container(fd);
        if (!c)
            break;

        /* Zero-length containers (e.g. EOF marker) end the walk. */
        if (c->length == 0) {
            cram_free_container(c);
            break;
        }

        /* First block after the container is the compression header block. */
        cram_block *comp_hdr_blk = cram_read_block(fd);
        if (!comp_hdr_blk) {
            cram_free_container(c);
            break;
        }

        /* Exercise the decompression path on the compression-header block;
           this is the same helper cram_decode_slice invokes on the embedded
           reference RAW block. */
        (void) cram_uncompress_block(comp_hdr_blk);
        cram_free_block(comp_hdr_blk);

        /* Then read and decompress the slice's own blocks.  Each slice is
           preceded by a slice-header block followed by num_blocks blocks.
           We read a bounded number of further blocks, decompressing each. */
        int blk_budget = 64;
        while (blk_budget-- > 0) {
            cram_block *b = cram_read_block(fd);
            if (!b)
                break;
            /* RAW (method 0) blocks whose uncomp_size > comp_size are the
               root cause; cram_uncompress_block / downstream readers trust
               uncomp_size as the real length of b->data. */
            (void) cram_uncompress_block(b);
            cram_free_block(b);
        }

        cram_free_container(c);
    }

    if (hdr)
        sam_hdr_destroy(hdr);

    hts_close(hf);
    return 0;
}