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
 * H5 route — cram_index build path.
 *
 * Root cause under test: a RAW (method 0) CRAM block is allocated with
 * comp_size bytes but keeps a file-supplied uncomp_size that may exceed
 * comp_size.  Every consumer that trusts uncomp_size over-reads the heap
 * allocation.  The reference harness drives this through sam_read1 ->
 * cram_get_bam_seq -> cram_decode_slice (the embedded-reference md5 path).
 *
 * This harness opens a DIFFERENT public route into the same region:
 * sam_index_build(), which on a CRAM file walks every container/slice to
 * build an index.  That index-build walk reaches cram_read_container,
 * cram_read_block and (for multiref slices) cram_index_build_multiref ->
 * cram_decode_slice, all of which trust the same under-validated block
 * sizes — none of which are reached by the read (sam_read1) harnesses in
 * this set.
 *
 * The only sound way to hand CRAM bytes to sam_index_build is via a file
 * (it re-opens by filename), so we write the fuzz bytes to a temp file and
 * let the indexer parse them.  No library-owned memory is freed by us.
 */

static int write_tmp(const uint8_t *data, size_t size, char *path_out) {
    /* Unique-ish name in the OSS-Fuzz sandbox tmp dir. */
    snprintf(path_out, 64, "/tmp/h5cram_%d.cram", (int)getpid());
    FILE *f = fopen(path_out, "wb");
    if (!f)
        return -1;
    if (size && fwrite(data, 1, size, f) != size) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* The PoC is a CRAM container; too-small inputs cannot be CRAM. */
    if (size < 4)
        return 0;

    /* Only bother with CRAM-shaped inputs: keeps us in the region and fast.
       (The seeded PoC begins "CRAM".)  We do NOT clamp any size fields; the
       fuzzer owns the whole byte range of the container. */
    if (!(data[0] == 'C' && data[1] == 'R' && data[2] == 'A' && data[3] == 'M'))
        return 0;

    char path[64];
    if (write_tmp(data, size, path) != 0)
        return 0;

    /* Primary new route: build an index over the CRAM file.  For CRAM this
       drives cram_read_container / cram_read_block over every slice and,
       for multiref slices, cram_index_build_multiref -> cram_decode_slice,
       exercising the same trust-the-size assumption through an entry point
       (sam_index_build) that the read harnesses never take.

       Carve the min_shift parameter from the tail of the fuzz input so the
       fuzzer can select CSI vs BAI-style indexing (0 => tbi/bai, >0 => csi),
       varying the index-build code path. */
    int min_shift = (size >= 1) ? (int)(data[size - 1] & 0x1f) : 0;

    /* sam_index_build re-opens the file by name; it never takes ownership of
       our path string and we must not free anything it returns here. */
    (void) sam_index_build(path, min_shift);

    /* Secondary pass through a *second* distinct route on the same bytes:
       open the CRAM and sweep records via sam_read1.  This re-enters the
       crash region after the index build has already parsed the containers,
       giving the fuzzer a second decode path from the same input without
       re-finding anything through a fresh code route.  We go through
       hts_open (by filename) rather than hts_hopen (in-memory), which the
       accepted harnesses use, so container I/O takes the file-backed path. */
    htsFile *in = hts_open(path, "rb");
    if (in) {
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                bam1_t *b = bam_init1();
                if (b) {
                    int n = 0;
                    /* Bound the loop so a pathological file can't stall the
                       fuzzer; each iteration decodes one record through
                       cram_get_bam_seq -> cram_decode_slice. */
                    while (n++ < 100000 && sam_read1(in, hdr, b) >= 0)
                        ;
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }
        hts_close(in);
    }

    /* Clean up our temp files (index + data) so the sandbox tmp dir does not
       fill up over a long run. */
    unlink(path);
    {
        char idx[80];
        snprintf(idx, sizeof(idx), "%s.crai", path);
        unlink(idx);
        snprintf(idx, sizeof(idx), "%s.csi", path);
        unlink(idx);
        snprintf(idx, sizeof(idx), "%s.bai", path);
        unlink(idx);
    }

    return 0;
}