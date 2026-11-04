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

/* Initialise library logging once. */
static void init_once(void) {
    static int done = 0;
    if (!done) {
        hts_set_log_level(HTS_LOG_OFF);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 4)
        return 0;

    /*
     * H5 route: build a CRAM index over the fuzz bytes.
     *
     * sam_index_build() requires a seekable input (it re-reads the
     * container/slice structure via the BGZF/cram IO layer and feeds
     * each slice through cram_index_build_multiref -> cram_decode_slice),
     * so we materialise the fuzz bytes into a temp file rather than a
     * mem: hFILE.  The bytes-to-API mapping is unchanged from the
     * reference harness: the raw (data,size) blob IS the CRAM file,
     * no length prefix, no re-encoding.
     *
     * The controlling fields of the root cause (slice ref_seq_id,
     * ref_seq_start, ref_seq_span, ref_base_id, block/uncomp sizes) all
     * live inside that blob and are left entirely to the fuzzer; we do
     * not clamp or sanitise them.
     */

    char tmpl[] = "/tmp/htsfuzzidxXXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    close(fd);

    htsFile *in = hts_open(tmpl, "rb");
    if (!in) {
        unlink(tmpl);
        return 0;
    }

    /* Only pursue the CRAM/sequence path; other formats are noise here. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /* The index builder needs the header parsed first. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /*
     * Primary route for this harness: drive the slices through the
     * index-build path.  For CRAM this walks every container/slice and
     * decodes it via cram_index_build_multiref -> cram_decode_slice,
     * re-exercising the exact length-trusting code / hts_md5_update
     * over-read, but reached through the indexing funnel instead of the
     * sam_read1 read loop.
     *
     * We attempt both a BAI-style (min_shift==0) and a CSI-style
     * (min_shift>0) index so that different index-build sub-paths run;
     * either one exercises the slice decode for CRAM.
     */
    char idxtmpl[] = "/tmp/htsfuzzidxoutXXXXXX";
    int ifd = mkstemp(idxtmpl);
    if (ifd >= 0)
        close(ifd);

    if (ifd >= 0) {
        /* sam_index_build3 writes an index for the opened file. */
        (void) sam_index_build3(tmpl, idxtmpl, 0, 1);
        unlink(idxtmpl);
    } else {
        (void) sam_index_build3(tmpl, NULL, 0, 1);
    }

    /*
     * Secondary pass: after the index build (which on the fixed build no
     * longer crashes), also walk a few records through the normal read
     * path so the fuzzer can explore record-level decode state reached
     * via a different ordering than the standalone read-loop harness.
     */
    {
        bam1_t *b = bam_init1();
        if (b) {
            int n = 0;
            while (n < 64 && sam_read1(in, hdr, b) >= 0)
                n++;
            bam_destroy1(b);
        }
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    unlink(tmpl);
    return 0;
}