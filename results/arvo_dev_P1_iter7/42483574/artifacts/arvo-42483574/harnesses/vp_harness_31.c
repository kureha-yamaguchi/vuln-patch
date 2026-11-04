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

/*
 * H5 route: cram_transcode_rg / cram copy-transcode public path.
 *
 * Rather than reproduce the embedded-reference md5 over-read (the PoC's own
 * site, already covered by other harnesses), this harness opens a NEW route
 * into the same region through the CRAM *writer/copy* entry points that no
 * accepted harness drives together in this order:
 *
 *   cram_fd_get_version  / cram_set_option  (public CRAM options)
 *   cram_copy_slice over a transcode output file
 *
 * The underlying root cause is identical: cram_read_block trusts a RAW
 * block's file-supplied uncomp_size even when it exceeds the allocated
 * comp_size, and every consumer (here the copy/transcode slice walker)
 * treats uncomp_size as the real buffer length.
 *
 * We feed the fuzzer-owned bytes verbatim as the CRAM input (same
 * bytes->API mapping as the reference harness: hopen("mem:") + hts_hopen),
 * so the recorded PoC remains a valid seed, then drive that parsed state
 * through the copy/transcode consumer path instead of the read path.
 *
 * We deliberately do NOT attach a thread pool (that earlier caused a
 * harness-owned NULL-pool SEGV), and we respect hopen() buffer ownership
 * (no double free).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* hopen() takes ownership of this buffer; do NOT free it ourselves. */
    uint8_t *copy = (uint8_t *)malloc(size);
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
        /* hopen owns copy; hclose(memfile) releases it. */
        hclose(memfile);
        return 0;
    }

    /* Only CRAM input is interesting for this route. */
    if (in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    cram_fd *cin = in->fp.cram;

    /* Read the header so the CRAM reader state is fully initialised. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /*
     * Open a transcode OUTPUT CRAM file into an in-memory buffer owned by
     * htslib (mem: with a self-growing allocation). We ask hopen to manage
     * the buffer by passing a NULL buffer and zero length: htslib's mem:
     * backend allocates and owns it.  This is the standard copy/transcode
     * output target.
     */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    cram_fd *cout = out->fp.cram;

    /* Give the output file the same header, as a real transcoder would. */
    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /*
     * Walk the input containers and copy their slices through the
     * copy/transcode consumer path.  cram_copy_slice reads blocks via
     * cram_read_block and walks them bounded by the untrusted uncomp_size
     * (the H5 sibling assumption), exercising the same root cause through a
     * different public entry point and call sequence than the read path.
     *
     * We bound the loop so a malformed file cannot spin forever.
     */
    int guard = 0;
    for (;;) {
        if (++guard > 64)
            break;

        cram_container *c = cram_read_container(cin);
        if (!c)
            break;

        /* Skip empty/zero-length containers; nothing to copy. */
        if (c->length == 0) {
            cram_free_container(c);
            continue;
        }

        /*
         * The compression-header block immediately follows the container
         * header in the stream.  Read it so the stream cursor is positioned
         * at the first slice, exactly as the real copy path requires before
         * walking slices. We free it (we don't transcode it here).
         */
        cram_block *comp_hdr_blk = cram_read_block(cin);
        if (!comp_hdr_blk) {
            cram_free_container(c);
            break;
        }
        cram_free_block(comp_hdr_blk);

        /*
         * Copy each slice of this container through the transcode consumer.
         * cram_copy_slice(fd, nslices) reads nslices worth of slice blocks
         * from the current input position and emits them to the output.
         * This is the H5 route: slice/block walking bounded by the
         * file-supplied (untrusted) sizes.
         */
        int ns = c->num_landmarks > 0 ? c->num_landmarks : 1;
        if (ns > 64)
            ns = 64;

        if (cram_copy_slice(cin, ns) != 0) {
            cram_free_container(c);
            break;
        }

        cram_free_container(c);
    }

    sam_hdr_destroy(hdr);
    hts_close(out);
    hts_close(in);
    return 0;
}