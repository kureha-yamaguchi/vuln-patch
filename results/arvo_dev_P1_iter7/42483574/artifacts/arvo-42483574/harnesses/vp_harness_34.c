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
 * H5-adjacent route: drive the opened CRAM file's blocks directly through
 * cram_read_block + cram_uncompress_block (uncovered region functions),
 * exercising the same RAW-block uncomp_size assumption at a DIFFERENT call
 * site than the PoC's embedded-reference / md5 path.
 *
 * We keep the reference harness's exact byte-to-API mapping: the raw
 * (data,size) bytes go to hopen("mem:") verbatim, then hts_hopen parses
 * them as a CRAM container.  We then read blocks from the live cram_fd and
 * add a metamorphic oracle for the RAW (method 0) invariant that the root
 * cause violates.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* hopen takes ownership? No: hopen does NOT take ownership of copy,
       but hts_hopen DOES.  Mirror the reference harness exactly. */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        /* hts_hopen failed: memfile still ours; close it (frees copy). */
        if (hclose(memfile) != 0) {
            /* nothing to do */
        }
        return 0;
    }

    /* Only interested in the CRAM route. */
    if (ht_file->format.format != cram) {
        hts_close(ht_file);
        return 0;
    }

    cram_fd *cfd = ht_file->fp.cram;
    if (!cfd) {
        hts_close(ht_file);
        return 0;
    }

    /* We must read the CRAM header via the public API first so the file
       state is consistent before we start reading containers/blocks. */
    sam_hdr_t *hdr = sam_hdr_read(ht_file);
    if (!hdr) {
        hts_close(ht_file);
        return 0;
    }

    /*
     * NEW ROUTE: walk containers and read each block directly, pushing them
     * through cram_uncompress_block.  This reaches cram_read_block +
     * cram_uncompress_block on the same crafted bytes but by a code path
     * distinct from cram_get_bam_seq/cram_decode_slice.
     *
     * For each block we check the RAW-block invariant that the root cause
     * violates: a method-0 (raw) block must have uncomp_size == comp_size.
     * If the library accepted a block that breaks this, we have evidence of
     * the underlying defect even if no over-read happens on this path.
     */
    int containers = 0;
    for (;;) {
        if (containers++ > 64)
            break;

        cram_container *c = cram_read_container(cfd);
        if (!c)
            break;

        if (c->length == 0) {
            cram_free_container(c);
            continue;
        }

        /* Read the compression header block for this container. */
        cram_block *comp_hdr_blk = cram_read_block(cfd);
        if (!comp_hdr_blk) {
            cram_free_container(c);
            break;
        }

        /* Oracle: RAW (method 0) blocks must satisfy uncomp_size==comp_size.
           cram_block_get_method / sizes are the public accessors. */
        {
            enum cram_block_method m = cram_block_get_method(comp_hdr_blk);
            int32_t csz = cram_block_get_comp_size(comp_hdr_blk);
            int32_t usz = cram_block_get_uncomp_size(comp_hdr_blk);
            if (m == RAW && usz > csz) {
                fprintf(stderr,
                        "[oracle:raw-size-mismatch] RAW block comp_size=%d "
                        "uncomp_size=%d (uncomp>comp)\n", csz, usz);
                abort();
            }
        }

        /* Decompress the comp-header block: this is the uncovered
           cram_uncompress_block route over a possibly-inflated RAW size. */
        (void) cram_uncompress_block(comp_hdr_blk);

        {
            enum cram_block_method m = cram_block_get_method(comp_hdr_blk);
            int32_t csz = cram_block_get_comp_size(comp_hdr_blk);
            int32_t usz = cram_block_get_uncomp_size(comp_hdr_blk);
            if (m == RAW && usz > csz) {
                fprintf(stderr,
                        "[oracle:raw-size-mismatch-post] RAW block comp_size=%d "
                        "uncomp_size=%d\n", csz, usz);
                abort();
            }
        }

        cram_free_block(comp_hdr_blk);

        /* Now read the slice data blocks for this container and push them
           through cram_uncompress_block too, hitting the RAW over-read
           assumption from the direct-read path. */
        int32_t num_landmarks = 0;
        (void) cram_container_get_landmarks(c, &num_landmarks);
        int nslices = num_landmarks > 0 ? num_landmarks : 1;
        if (nslices > 64) nslices = 64;

        int sidx;
        for (sidx = 0; sidx < nslices; sidx++) {
            cram_block *sb = cram_read_block(cfd);
            if (!sb)
                break;

            enum cram_block_method m = cram_block_get_method(sb);
            int32_t csz = cram_block_get_comp_size(sb);
            int32_t usz = cram_block_get_uncomp_size(sb);
            if (m == RAW && usz > csz) {
                fprintf(stderr,
                        "[oracle:raw-size-mismatch-slice] RAW block "
                        "comp_size=%d uncomp_size=%d\n", csz, usz);
                abort();
            }

            /* Force a decompress/read over the untrusted size. */
            (void) cram_uncompress_block(sb);

            cram_free_block(sb);
        }

        cram_free_container(c);
    }

    sam_hdr_destroy(hdr);
    hts_close(ht_file);
    return 0;
}