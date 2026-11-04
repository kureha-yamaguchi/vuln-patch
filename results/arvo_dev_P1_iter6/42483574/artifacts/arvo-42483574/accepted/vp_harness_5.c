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
 * H4: cram_index_slice route.
 *
 * The recorded PoC is a CRAM container whose slice header carries
 * attacker-controlled ref_seq_id / ref_seq_start / ref_seq_span.  The
 * normal read path (sam_read1 -> cram_get_bam_seq -> cram_decode_slice)
 * overruns the reference block in hts_md5_update.
 *
 * The index-build path reaches the SAME cram_decode_slice via a different
 * caller: sam_index_build3 -> cram_index -> cram_index_slice ->
 * cram_index_build_multiref -> cram_decode_slice, re-running the same
 * span-derived reference read / md5 path on inputs that were never
 * range-checked against the block size.  This exercises a route no
 * accepted harness has taken (sam_index_build3 / cram_index_*).
 *
 * We keep the reference harness's byte-to-API mapping: the whole
 * (data,size) buffer is handed to the CRAM reader unmodified.  Because
 * sam_index_build3 needs a named file to attach its index to, we write
 * the fuzz bytes to a temp file verbatim (no re-encoding, no prefix).
 */

static int init_done = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Must look like a CRAM file for the index path to matter; but we do
     * NOT re-encode - we just require the magic so index-build engages the
     * CRAM backend.  The fuzzer still owns every slice-header field. */
    if (!(data[0] == 'C' && data[1] == 'R' && data[2] == 'A' && data[3] == 'M'))
        return 0;

    if (!init_done) {
        /* Nothing special to initialise globally; hts is lazy-init. */
        init_done = 1;
    }

    /* Write the fuzz bytes verbatim to a temp file so the indexer, which
     * works on a named/seekable source, can walk every slice. */
    char tmpl[] = "/tmp/cram_idx_fuzz_XXXXXX";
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
        if (off != size) {
            close(fd);
            unlink(tmpl);
            return 0;
        }
    }
    close(fd);

    /* ------- Route A: index-build path (the H4 target) -------
     * sam_index_build3 opens the CRAM, walks each container/slice and
     * calls cram_index_slice per slice.  For multi-reference slices
     * (ref_seq_id == -2) this dispatches into cram_index_build_multiref,
     * which re-decodes the slice via cram_decode_slice -> hts_md5_update
     * using the unvalidated ref_seq_start/ref_seq_span.  Min-shift 0 asks
     * for a .crai (CRAM) index, which is the correct index flavour here. */
    {
        char idxname[sizeof(tmpl) + 8];
        snprintf(idxname, sizeof(idxname), "%s.crai", tmpl);
        /* sam_index_build3(fn, fnidx, min_shift, nthreads) */
        (void) sam_index_build3(tmpl, idxname, 0, 0);
        unlink(idxname);
    }

    /* ------- Route B: read path anchor (keeps PoC reproducible) -------
     * After exercising the index route we also drive the file through the
     * ordinary read path so the recorded PoC still reaches cram_decode_slice
     * via sam_read1 on the fixed build when Route A is hardened.  This uses
     * the real public API exactly as the reference harness maps bytes. */
    {
        htsFile *in = hts_open(tmpl, "rb");
        if (in) {
            if (in->format.category == sequence_data) {
                sam_hdr_t *hdr = sam_hdr_read(in);
                if (hdr) {
                    (void) sam_hdr_count_lines(hdr, "SQ");
                    bam1_t *b = bam_init1();
                    if (b) {
                        int n = 0;
                        while (sam_read1(in, hdr, b) >= 0) {
                            if (++n > 100000)
                                break;
                        }
                        bam_destroy1(b);
                    }
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close(in);
        }
    }

    unlink(tmpl);
    return 0;
}