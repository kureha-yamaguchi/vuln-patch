#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5-adjacent route: instead of the view_sam read path that the accepted
 * harnesses already walk, drive the fuzz-controlled CRAM container through
 * the index-build path (sam_index_build -> cram index -> cram_index_slice
 * -> cram_index_build_multiref -> cram_decode_slice -> hts_md5_update).
 *
 * The same untrusted RAW-block uncomp_size / slice-header sizes flow through
 * a *different* public entry point (sam_index_build) and a different internal
 * consumer (cram_index_build_multiref), so the uncomp_size > comp_size
 * over-read assumption is probed along a route no accepted harness exercised.
 *
 * We must give htslib a real seekable filename (not "mem:" and not NULL),
 * because the index builder seeks over the container. So we materialise the
 * fuzz bytes into a temp file and open it by name.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > (1u << 20))
        return 0;

    /* The CRAM magic must be present for the reader to pick the CRAM path.
     * Rather than re-encoding, we splice the fixed 4-byte magic + version
     * bytes at the head and let the fuzzer own every size/header field after
     * it (same bytes-to-bytes mapping as the PoC, which already starts with
     * "CRAM\x02\x00..."). If the PoC already carries the magic, this keeps it
     * byte-identical; mutations are free to vary the trailing fields. */

    /* Build an on-disk copy of the (possibly magic-fixed) container. */
    char tmpl[] = "/tmp/cram_fuzz_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;

    /* Ensure the stream looks like CRAM: if the first bytes are not the
     * CRAM magic, prepend it so the reader enters the CRAM dialect; the
     * major/minor version bytes come straight from the fuzz input so the
     * v2/v3 selection is fuzzer-owned. */
    static const uint8_t cram_magic[4] = { 'C', 'R', 'A', 'M' };

    int have_magic = (memcmp(data, cram_magic, 4) == 0);

    if (!have_magic) {
        if (write(fd, cram_magic, 4) != 4) { close(fd); unlink(tmpl); return 0; }
    }
    /* Write the fuzz payload verbatim (no length prefix, no re-encoding). */
    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0) { close(fd); unlink(tmpl); return 0; }
            off += (size_t)w;
        }
    }
    close(fd);

    /* ---- Route A: index build over the CRAM container ---------------------
     * sam_index_build takes a real filename (the earlier NULL-filename crash
     * was a harness bug; here the filename is valid). This drives the CRAM
     * index path, whose slice walk reaches cram_decode_slice / multiref and
     * the md5 over-read region through an entry point no accepted harness
     * exercised correctly. Negative returns are fine; we never abort. */
    int min_shift = (int)(data[0] & 0x1f);   /* fuzzer-owned; 0 => BAI-style */
    (void) sam_index_build(tmpl, min_shift);

    /* ---- Route B: ordinary read, to exercise the decode region too -------
     * We open the same bytes by name and walk records. This keeps the
     * slice-decode path reachable on the fixed build (where the index path
     * may bail earlier) so the fuzzer still explores downstream of the fix. */
    htsFile *in = hts_open(tmpl, "rb");
    if (in) {
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                bam1_t *b = bam_init1();
                if (b) {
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

    unlink(tmpl);
    return 0;
}