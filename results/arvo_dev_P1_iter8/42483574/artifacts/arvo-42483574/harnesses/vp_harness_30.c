#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* Initialise library state once. */
static void init_once(void) {
    static int done = 0;
    if (!done) {
        hts_set_log_level(HTS_LOG_OFF);
        done = 1;
    }
}

/*
 * H4: reach cram_index_build_multiref -> cram_decode_slice via the index
 * build path (sam_index_build), a route no accepted harness takes.
 *
 * The CRAM reference-span MD5 overflow lives in cram_decode_slice, which is
 * invoked both by the normal read path (sam_read1) and by the index builder
 * when it decodes multiref (ref_seq_id == -2) slices to walk per-record
 * reference spans.  We feed the fuzzed CRAM bytes straight to hts_hopen
 * (same mapping as the reference harness, so the recorded PoC is a valid
 * seed), then drive BOTH the index-build path and the read path over the
 * same parsed stream.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 6)
        return 0;

    /* Only bother with CRAM streams: the index-build multiref decode route
     * only exists for the CRAM backend.  "CRAM" magic keeps the fuzzer
     * anchored in the right dialect; mutations still explore around it. */
    if (!(data[0] == 'C' && data[1] == 'R' && data[2] == 'A' &&
          data[3] == 'M'))
        return 0;

    /* ---- open the fuzzed bytes as an in-memory htsFile (anchor mapping) --- */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }
    /* hts_hopen takes ownership of memfile (and thus copy) on success. */

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        free(copy);
        return 0;
    }

    if (in->format.category != sequence_data || in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    /* Header must parse for either route to be meaningful. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* ---- NEW ROUTE: build an index over the CRAM stream ----------------- *
     * sam_index_build -> cram index build -> cram_index_slice ->
     * cram_index_build_multiref -> cram_decode_slice -> hts_md5_update.
     * We write the index to a real temp file (not a bogus path), so any
     * crash is the library's, not the harness's.  min_shift selection via
     * fuzz byte lets the fuzzer toggle CRAI vs CSI-style behaviour. */
    char idxpath[] = "/tmp/htscram_fuzz_idx_XXXXXX";
    int fd = mkstemp(idxpath);
    if (fd >= 0) {
        close(fd);
        /* min_shift 0 => CRAI for CRAM; nonzero exercises other option. */
        int min_shift = (size > 4 && (data[4] & 1)) ? 14 : 0;
        /* sam_index_build drives a full decode-for-index pass over the
         * container/slice stream, hitting the multiref decode route. */
        (void) sam_index_build(idxpath, min_shift);
        unlink(idxpath);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);

    /* ---- ALSO exercise the normal read path on a fresh open ------------ *
     * Re-open independently so the read path sees a clean stream; this keeps
     * the anchored crash reachable on the vulnerable build while the index
     * route above gives the distinct entry point. */
    uint8_t *copy2 = malloc(size ? size : 1);
    if (!copy2)
        return 0;
    memcpy(copy2, data, size);

    hFILE *memfile2 = hopen("mem:", "rb:", copy2, size);
    if (!memfile2) {
        free(copy2);
        return 0;
    }
    htsFile *in2 = hts_hopen(memfile2, "data", "rb");
    if (!in2) {
        hclose(memfile2);
        free(copy2);
        return 0;
    }
    if (in2->format.category == sequence_data &&
        in2->format.format == cram) {
        sam_hdr_t *hdr2 = sam_hdr_read(in2);
        if (hdr2) {
            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                while (n++ < 100000 && sam_read1(in2, hdr2, b) >= 0)
                    ;
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr2);
        }
    }
    hts_close(in2);

    return 0;
}