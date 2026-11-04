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
#include "htslib/cram.h"

/* cram_index_build is declared in htslib/cram.h as a public API:
 *   int cram_index_build(cram_fd *fd, const char *fn, const char *fn_idx);
 * It walks every container/slice of the CRAM and, for multi-reference
 * slices (ref_seq_id == -2), dispatches to cram_index_build_multiref,
 * which re-runs cram_decode_slice on the slice using the untrusted
 * ref_seq_start/ref_seq_span header fields -> the same md5/reference
 * read path that overruns in cram_decode_slice. This is H3: a route in
 * that does NOT go through sam_read1/cram_get_bam_seq. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > (1u << 20))
        return 0;

    /* The CRAM magic the library checks; keep the PoC seed valid by only
     * anchoring on it when the fuzzer hasn't already supplied it. The seed
     * already begins with "CRAM\x02" so we pass it straight through. */

    /* cram_index_build needs a seekable, named file (it re-reads the file
     * by path to build the .crai). A mem: stream is not seekable the way
     * the index builder wants, so we materialise the fuzz bytes to a temp
     * file. Keep this cheap. */
    char path[] = "/tmp/htscram_h3_XXXXXX";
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

    /* Open through hts so the format is detected exactly as the PoC seed
     * drives it. If it isn't CRAM, we leave quickly. */
    htsFile *hf = hts_open(path, "rb");
    if (!hf) {
        unlink(path);
        return 0;
    }

    if (hf->format.format != cram) {
        hts_close(hf);
        unlink(path);
        return 0;
    }

    cram_fd *cfd = hf->fp.cram;
    if (!cfd) {
        hts_close(hf);
        unlink(path);
        return 0;
    }

    /* Read the header first so the comp_hdr / reference machinery is wired
     * up the same way a normal decode would wire it. */
    sam_hdr_t *hdr = sam_hdr_read(hf);

    /* NEW ROUTE: build the CRAM index. This walks containers/slices and
     * for multiref slices calls cram_index_build_multiref -> cram_decode_slice,
     * reaching hts_md5_update via a path view_sam/sam_read1 never takes.
     * The slice header's ref_seq_id/ref_seq_start/ref_seq_span come straight
     * from the (fuzzed) bytes and are not re-bounded against the allocated
     * block before the md5/reference read. */
    char idxpath[sizeof(path) + 8];
    snprintf(idxpath, sizeof(idxpath), "%s.crai", path);

    (void) cram_index_build(cfd, path, idxpath);

    if (hdr)
        sam_hdr_destroy(hdr);
    hts_close(hf);

    unlink(idxpath);
    unlink(path);
    return 0;
}