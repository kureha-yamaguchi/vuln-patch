#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * H5: cram_transcode_rg route.
 *
 * Root cause: cram_read_block trusts a RAW block's file-supplied uncomp_size
 * even when uncomp_size > comp_size (the real allocation). cram_transcode_rg
 * walks the decoded compression-header block bounded by
 * cram_block_get_uncomp_size(o_blk) using safe_itf8_get / cp += i32, then
 * cram_block_append copies i32 bytes -- all past the comp_size allocation.
 *
 * This harness opens the fuzzed bytes as an input CRAM via the in-memory
 * hfile API (same bytes->API mapping as the reference harness), opens an
 * output CRAM, reads the first container, and drives cram_transcode_rg with
 * a single RG mapping -- a different public entry point than the sam_read1
 * path used by the PoC, reaching cram_read_block / the uncomp_size walk from
 * cram/cram_external.c instead of cram/cram_decode.c.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 26)
        return 0;

    /* Build the in-memory input file from the fuzz bytes verbatim. */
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
        return 0;
    }

    /* Only a CRAM input is useful for the transcode path. */
    if (in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    cram_fd *cin = in->fp.cram;
    if (!cin) {
        hts_close(in);
        return 0;
    }

    /* Output CRAM to /dev/null so the encode side has somewhere to write. */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out) {
        hts_close(in);
        return 0;
    }
    cram_fd *cout = out->fp.cram;
    if (!cout) {
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /* Read the input header so the CRAM machinery is initialised, and
       mirror it to the output so the encoder is primed. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(out);
        hts_close(in);
        return 0;
    }

    if (cram_set_header(cout, hdr) != 0) {
        /* Could not set header on output; still safe to tear down. */
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /* Read the first container from the input file.  The container header
       and landmarks are file-controlled; the next block read inside
       cram_transcode_rg is the compression-header block whose uncomp_size
       may overstate comp_size for a RAW block. */
    cram_container *c = cram_read_container(cin);
    if (!c) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /* Single RG mapping, as cram_transcode_rg only supports nrg == 1.
       Carve the RG id values from the fuzz bytes so the fuzzer owns them;
       do not clamp them to "safe" values. */
    int in_rg  = (int)(int8_t)data[size - 1];
    int out_rg = (int)(int8_t)data[size - 2];
    int nrg = 1;

    /* Drive the sibling route: this reads the compression-header block via
       cram_read_block, decodes it, then walks it bounded by uncomp_size and
       cram_block_append-copies i32 bytes -- the H5 overflow site. */
    (void) cram_transcode_rg(cin, cout, c, nrg, &in_rg, &out_rg);

    /* c is consumed/owned by the transcode machinery on success; on failure
       the library may still hold references.  Do not free it ourselves --
       let hts_close tear everything down. */

    sam_hdr_destroy(hdr);
    hts_close(out);
    hts_close(in);
    return 0;
}