#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/* Open the fuzz bytes as an htsFile backed by an in-memory hFILE.
 * hts_hopen takes ownership of the hFILE; the copy buffer is owned by hopen's
 * caller semantics (hopen does NOT take ownership), so we free it only on the
 * early failure path before hts_hopen succeeds. */
static htsFile *open_mem(const uint8_t *data, size_t size, uint8_t **copy_out) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);
        free(copy);
        return NULL;
    }
    *copy_out = copy;
    return hf;
}

/* Drive the read path once, counting decoded records.  Returns -1 on a decode
 * error from the library, else a non-negative count. */
static long read_path_count(htsFile *hf) {
    sam_hdr_t *hdr = sam_hdr_read(hf);
    if (!hdr)
        return -1;

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return -1;
    }

    long n = 0;
    int r;
    /* Bound the loop so a pathological container can't stall the fuzzer. */
    while (n < 100000 && (r = sam_read1(hf, hdr, b)) >= 0) {
        n++;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        hts_set_log_level(HTS_LOG_OFF);
        inited = 1;
    }

    if (size < 6)
        return 0;

    /* Carve a thread count from the first byte so the fuzzer owns whether the
     * pooled decode path (cram_decode_slice_thread via cram_decode_slice_mt)
     * is exercised.  Give the full small range; do not clamp to "safe". */
    int nthreads = (int)(data[0] & 0x07); /* 0..7 */

    /* ---- Route A: CRAM indexing path into cram_decode_slice ----
     * cram_index_build_multiref() calls cram_decode_slice() while building an
     * index over a multi-reference container.  This reaches the same
     * length-trusting decode / hts_md5_update code as the read path but via
     * the indexing call graph, a route no accepted harness walks.  We build
     * the index straight from the in-memory CRAM stream. */
    {
        uint8_t *copyA = NULL;
        htsFile *hfA = open_mem(data, size, &copyA);
        if (hfA) {
            if (nthreads > 0)
                hts_set_threads(hfA, nthreads);

            /* sam_index_build3 with a NULL output path builds the index in
             * memory and, for CRAM, walks containers/slices via
             * cram_index_build_multiref -> cram_decode_slice. */
            sam_hdr_t *hdrA = sam_hdr_read(hfA);
            if (hdrA) {
                /* min_shift 0 selects the native (CRAI) index style for CRAM;
                 * NULL fnidx keeps it in-memory. */
                (void) sam_index_build3(hfA, NULL, 0, nthreads);
                sam_hdr_destroy(hdrA);
            }
            hts_close(hfA);
            free(copyA);
        }
    }

    /* ---- Route B: metamorphic determinism oracle on the read path ----
     * Decoding the same bytes twice (once single-threaded, once with the pool)
     * must yield the same number of successfully decoded records: the CRAM
     * decoder is deterministic and the thread pool only parallelises work, it
     * must not change the set of records produced.  A divergence that is not a
     * crash still signals that the slice/length trust produced observably
     * different output on one of the two paths. */
    {
        uint8_t *copy1 = NULL, *copy2 = NULL;
        htsFile *hf1 = open_mem(data, size, &copy1);
        long c1 = -2;
        if (hf1) {
            /* single-threaded decode */
            c1 = read_path_count(hf1);
            hts_close(hf1);
            free(copy1);
        }

        htsFile *hf2 = open_mem(data, size, &copy2);
        long c2 = -2;
        if (hf2) {
            if (nthreads > 0)
                hts_set_threads(hf2, nthreads);
            c2 = read_path_count(hf2);
            hts_close(hf2);
            free(copy2);
        }

        /* Only assert when both opens succeeded and both decodes ran to a
         * clean end (>= 0).  If either side errored out (-1) or failed to open
         * (-2) we don't have two comparable runs, so stay quiet to avoid
         * false positives on inputs the library legitimately rejected on one
         * path (e.g. different EOF handling).  We also require the pool path to
         * actually have been requested, else both runs are identical by
         * construction. */
        if (nthreads > 0 && c1 >= 0 && c2 >= 0 && c1 != c2) {
            fprintf(stderr,
                    "[oracle:cram_mt_record_count] single-threaded decoded %ld "
                    "records but multi-threaded (%d threads) decoded %ld\n",
                    c1, nthreads, c2);
            abort();
        }
    }

    return 0;
}