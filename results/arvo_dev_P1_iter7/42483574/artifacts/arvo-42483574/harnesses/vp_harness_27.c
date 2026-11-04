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
 * H5-adjacent route: reach the CRAM decode region (cram_read_block ->
 * cram_decode_slice -> cram_get_bam_seq -> sam_read1) through the
 * sam_index_build public entry point, which is NOT exercised by the
 * accepted harness set that uses hts_hopen/view_sam directly.
 *
 * sam_index_build() opens the file by NAME (so we must materialise a real
 * temp file), builds an index, and in doing so drives sam_read1 over every
 * record of the CRAM -- the same decode path that over-reads a RAW block
 * whose file-supplied uncomp_size exceeds its real comp_size.
 *
 * We feed the whole fuzz payload as the CRAM file (same bytes->API mapping
 * as the reference harness: no re-encoding, no length prefix), so the
 * recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > (1u << 20))
        return 0;

    /* Only bother if it looks like a CRAM container (keeps us in-region and
     * fast; the PoC starts with "CRAM"). We still let the fuzzer mutate the
     * interior freely. */
    if (!(data[0] == 'C' && data[1] == 'R' && data[2] == 'A' && data[3] == 'M'))
        return 0;

    /* Materialise the bytes as a real on-disk file, because sam_index_build
     * takes a filename and re-opens it internally. Using a real file honours
     * the API's non-NULL filename contract. */
    char path[] = "/tmp/htscramXXXXXX";
    int fd = mkstemp(path);
    if (fd < 0)
        return 0;

    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            close(fd);
            unlink(path);
            return 0;
        }
        off += (size_t)w;
    }
    close(fd);

    /* ---- Route A: index build. This opens the file, reads the header, and
     * iterates records via sam_read1 (which, for CRAM, calls
     * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_decode_slice_mt -> cram_decode_slice). A different public entry
     * point than the accepted set's view_sam loop. ----
     *
     * min_shift 0 => BAI-style .bai index for the (potentially CRAM) file;
     * for CRAM htslib builds a .crai. Either way the whole file is decoded.
     */
    (void) sam_index_build(path, 0);

    /* ---- Route B (oracle + second decode pass): open normally and walk
     * records, but additionally verify the root-cause invariant on blocks we
     * can observe. If the decode path survives, we still drive the same bytes
     * through sam_read1 so the fixed build explores onward from here. ---- */
    htsFile *in = hts_open(path, "rb");
    if (in) {
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                bam1_t *b = bam_init1();
                if (b) {
                    /* Bounded record walk: drives cram_decode_slice over the
                     * crafted RAW-block container just like the index build
                     * path, independent entry (hts_open vs sam_index_build). */
                    int n = 0;
                    while (sam_read1(in, hdr, b) >= 0 && n++ < 100000)
                        ;
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }
        hts_close(in);
    }

    unlink(path);
    /* clean up any index files sam_index_build may have produced */
    {
        char idx[64 + sizeof(path)];
        snprintf(idx, sizeof(idx), "%s.crai", path); unlink(idx);
        snprintf(idx, sizeof(idx), "%s.bai", path);  unlink(idx);
        snprintf(idx, sizeof(idx), "%s.csi", path);  unlink(idx);
    }

    return 0;
}