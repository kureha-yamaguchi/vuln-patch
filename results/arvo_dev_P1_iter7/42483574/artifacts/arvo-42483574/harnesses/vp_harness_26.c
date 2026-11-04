#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5 route: reach the CRAM decode region (cram_get_bam_seq ->
 * cram_decode_slice -> hts_md5_update) through a DIFFERENT public entry
 * point than the accepted harnesses' plain view loop.
 *
 * The accepted set already drives sam_read1 via a mem: hFILE read loop.
 * Here we additionally route the same bytes through sam_index_build(), a
 * public indexer entry point (sam_index -> sam_read1 -> cram_get_bam_seq)
 * that walks every record in the CRAM file to build an index. This forces
 * cram_next_slice / cram_decode_slice over the whole file via a distinct
 * caller chain, exercising the same untrusted uncomp_size assumption from
 * a route no accepted harness uses in a real (non-NULL-filename) way.
 *
 * We give the indexer a real on-disk file (it needs a seekable, named
 * source), with a valid non-NULL filename, satisfying the API contract
 * that the earlier NULL-filename attempt violated.
 */

static int write_tmp(const char *path, const uint8_t *data, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* The PoC maps raw bytes directly to the CRAM container; keep that
     * mapping intact so the seed stays valid. We just need the bytes on
     * disk under a real filename for the indexer path. */
    char path[64];
    snprintf(path, sizeof(path), "/tmp/htsfuzz_%d.cram", (int)getpid());

    if (write_tmp(path, data, size) != 0)
        return 0;

    /* ---- Route 1: index-build entry point (distinct public API). ----
     * sam_index_build opens the file itself and iterates every record via
     * sam_read1 -> cram_get_bam_seq, driving cram_decode_slice over the
     * whole file. min_shift derived from fuzz bytes to vary BAI/CSI path. */
    int min_shift = (int)(data[0] & 0x1f);   /* 0..31: 0 -> BAI, else CSI */
    /* sam_index_build takes a non-NULL filename (contract satisfied). */
    (void) sam_index_build(path, min_shift);

    /* ---- Route 2: direct read loop through hts_open on the same file. ----
     * This reaches cram_get_bam_seq through the sam_read1 reader path and
     * keeps the anchor alive for the seeded PoC. We use the named-file
     * open (not mem:) so there is no buffer-ownership ambiguity. */
    htsFile *in = hts_open(path, "rb");
    if (in) {
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                bam1_t *b = bam_init1();
                if (b) {
                    int n = 0;
                    /* Bound the loop so a pathological file can't spin. */
                    while (n++ < 100000 && sam_read1(in, hdr, b) >= 0)
                        ;
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }
        hts_close(in);
    }

    unlink(path);
    return 0;
}