#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5: cram_transcode_rg sibling route.
 *
 * Root cause under test: cram_read_block trusts a file-supplied uncomp_size
 * for RAW (method 0) blocks without checking uncomp_size == comp_size, so every
 * consumer that walks b->data up to b->uncomp_size over-reads the comp_size
 * allocation.  cram_transcode_rg is such a consumer: it reads the compression
 * header block via cram_read_block(), then scans it up to
 * cram_block_get_uncomp_size(o_blk) with safe_itf8_get / cram_block_append.
 *
 * Route taken here: open the fuzzed bytes as a CRAM file via the public
 * hopen/hts_hopen path (same bytes-to-API mapping as the reference harness, so
 * the recorded PoC remains a valid seed), read the header, then open a second
 * in-memory CRAM output and invoke cram_transcode_rg(in, out, container, ...)
 * with a container obtained from the library's own read path.  This keeps the
 * API contract (the container's comp_hdr_block is populated by the library),
 * and exercises the transcode consumer of the untrusted uncomp_size instead of
 * the embedded-reference/md5 path exercised by the view_sam harnesses.
 */

/* Declarations from cram's public-ish API (cram.h is installed with htslib).
 * We declare the subset we use with the types we can treat opaquely. */
typedef struct cram_fd cram_fd;
typedef struct cram_container cram_container;

extern cram_fd *cram_open(const char *filename, const char *mode);
extern int cram_close(cram_fd *fd);
extern cram_container *cram_read_container(cram_fd *fd);
extern struct cram_block *cram_read_block(cram_fd *fd);
extern void cram_free_container(cram_container *c);
extern int cram_transcode_rg(cram_fd *in, cram_fd *out,
                             cram_container *c,
                             int nrg, int *in_rg, int *out_rg);

/* cram_fd exposes a SAM/BAM header pointer; use the htsFile accessor path
 * instead so we don't need cram_fd internals.  We reach cram_fd via htsFile. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 26)   /* need at least a CRAM file definition */
        return 0;

    /* ---- open the fuzzed bytes as an in-memory hts file ---- */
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
        hclose(memfile);   /* hts_hopen failed: we still own memfile */
        return 0;
    }

    /* Only proceed for CRAM input; anything else is noise for this route. */
    if (in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    cram_fd *cin = in->fp.cram;
    if (!cin) {
        hts_close(in);
        return 0;
    }

    /* Force header parse via the public API so cram_fd's SAM header exists. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* ---- set up an in-memory CRAM output so transcode has somewhere to go ---- */
    size_t outcap = (size * 2) + 4096;
    uint8_t *outbuf = malloc(outcap);
    htsFile *out = NULL;
    cram_fd *cout = NULL;
    if (outbuf) {
        hFILE *omem = hopen("mem:", "wb:", outbuf, outcap);
        if (omem) {
            out = hts_hopen(omem, "out", "wc");  /* "wc" = write CRAM */
            if (!out)
                hclose(omem);
        } else {
            free(outbuf);
            outbuf = NULL;
        }
    }

    if (out && out->format.format == cram)
        cout = out->fp.cram;

    /* ---- read a container from the library's own read path ---- */
    /* cram_read_container populates the container header; we must then read and
     * attach the compression-header block ourselves to respect the API contract
     * that cram_transcode_rg relies on (it reads the comp-hdr block via
     * cram_read_block on the SAME fd it was positioned at). */
    cram_container *c = cram_read_container(cin);
    if (c && cout) {
        /* Carve the RG mapping from the fuzz bytes; give libFuzzer full range
         * over these fields so the single-RG assumption and the mapping values
         * can both be mutated. */
        int in_rg  = (int)(int8_t)data[0];
        int out_rg = (int)(int8_t)data[1];
        int nrg    = (int)(uint8_t)data[2];  /* 0..255; cram_transcode_rg only
                                                accepts 1, rejects others */

        /* cram_transcode_rg itself calls cram_read_block(in) to fetch the
         * compression-header block off the current fd position (just after the
         * container header), then scans it up to its uncomp_size.  That is the
         * RAW-block over-read under test.  We do NOT pre-read/attach the block
         * because the function reads it internally; passing a freshly-read
         * container with a valid (non-NULL) landmark table keeps the contract. */
        (void) cram_transcode_rg(cin, cout, c, nrg, &in_rg, &out_rg);
    }

    if (c)
        cram_free_container(c);

    /* ---- teardown; never free/close what the library still owns ---- */
    sam_hdr_destroy(hdr);
    if (out)
        hts_close(out);
    else if (outbuf)
        free(outbuf);
    hts_close(in);

    return 0;
}