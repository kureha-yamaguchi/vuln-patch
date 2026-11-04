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
#include "htslib/vcf.h"

/* H4: drive the CRAM bytes through the index-build route, which walks
 * containers/slices via cram_index_build_multiref -> cram_decode_slice.
 * This is a separate public entry point (sam_index_build* on a seekable
 * file) from the sam_read1 streaming path used by earlier harnesses.
 *
 * The slice-header-driven reference span (ref_seq_start/ref_seq_span vs
 * block uncomp_size) is the untrusted quantity feeding the md5/ref reads;
 * the multiref index builder decodes slices with the same unchecked
 * assumption, so it can reach the equivalent out-of-bounds reference read.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Write the fuzz bytes verbatim to a seekable temp file. Index
     * building on CRAM requires a real (seekable) backing file; the
     * in-memory hopen path used by the reference harness cannot drive
     * sam_index_build through cram_index_build_multiref. We keep the
     * PoC's bytes-to-API mapping (the raw CRAM file) unchanged. */
    char path[] = "/tmp/hts_fuzz_cramXXXXXX";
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
    if (close(fd) != 0) {
        unlink(path);
        return 0;
    }

    /* Open the file for reading through the full hts machinery so that
     * the format is auto-detected as CRAM when the bytes match. */
    htsFile *in = hts_open(path, "rb");
    if (!in) {
        unlink(path);
        return 0;
    }

    /* Only pursue the index-build route for sequence data (SAM/BAM/CRAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        unlink(path);
        return 0;
    }

    /* Reading the header forces header parsing (mirrors the reference
     * harness) and is a prerequisite for a meaningful index build. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        unlink(path);
        return 0;
    }

    /* Primary new route: build the index in-memory via sam_index_build3.
     * For CRAM this walks every container and slice through
     * cram_index_build_multiref -> cram_decode_slice, decoding slices
     * with the file-supplied ref_seq_start/ref_seq_span fields and thus
     * reaching the reference-span reads along a path distinct from the
     * sam_read1 streaming decoder. nthreads=0, min_shift drawn from the
     * input so the multiref (CSI-style) vs BAI path can both be explored. */
    int min_shift = (int)(data[0] & 0x1f);       /* 0..31 */
    int nthreads  = (int)(data[1] & 0x01);       /* 0 or 1 */

    hts_close(in);

    /* sam_index_build* reopens the file internally for the index walk,
     * reaching cram_index_build_multiref for CRAM inputs. */
    (void) sam_index_build3(path, NULL, min_shift, nthreads);

    /* Also exercise the default-name variant to open a second internal
     * route through the same builder with differing parameters. */
    (void) sam_index_build(path, (data[2] & 1) ? min_shift : 0);

    sam_hdr_destroy(hdr);
    unlink(path);
    /* Clean up any index file that may have been produced. */
    {
        char idx[sizeof(path) + 8];
        snprintf(idx, sizeof(idx), "%s.crai", path);
        unlink(idx);
        snprintf(idx, sizeof(idx), "%s.csi", path);
        unlink(idx);
        snprintf(idx, sizeof(idx), "%s.bai", path);
        unlink(idx);
    }
    return 0;
}