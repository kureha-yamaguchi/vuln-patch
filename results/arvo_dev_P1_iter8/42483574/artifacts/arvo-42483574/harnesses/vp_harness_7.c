#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * H5: cram_decode_estimate_sizes.
 *
 * Root cause: cram_decode_slice preallocates seqs/qual/name blocks from
 * qsize/nsize estimated by cram_decode_estimate_sizes using untrusted
 * RL/read-length data series and num_records.  When the estimate diverges
 * from the actual decoded length, out-of-bounds reads/writes occur in the
 * same slice-decode path that owns the MD5 overflow.
 *
 * Route: public API sam_read1() -> cram_get_bam_seq -> cram_get_seq ->
 * cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice ->
 * cram_decode_estimate_sizes.  We additionally exercise the multi-threaded
 * decode path by enabling a thread pool via hts_set_opt(), a route the
 * reference harness does not take, so the fuzzer explores the estimate
 * divergence under both single- and multi-threaded dispatch.
 *
 * We keep the PoC byte-to-API mapping intact: the whole (data,size) buffer
 * is handed to hopen("mem:")/hts_hopen exactly as the reference harness does,
 * so the recorded CRAM PoC remains a valid seed.  We carve one control byte
 * from the input to choose the decode mode (threads on/off) so libFuzzer can
 * drive the RL series through either dispatch path.
 */

static htsThreadPool g_pool = {NULL, 0};

static void init_pool_once(void) {
    static int done = 0;
    if (done) return;
    done = 1;
    g_pool.pool = hts_tpool_init(2);
    g_pool.qsize = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve a mode selector from the first byte. The remaining bytes are
     * handed to the library verbatim so the PoC seed stays valid; the CRAM
     * magic is detected by hts_hopen from the payload itself. */
    int want_threads = data[0] & 1;

    /* hopen does not take ownership of the copy; hts_hopen does. */
    uint8_t *copy = (uint8_t *)malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* Enable multi-threaded decode on roughly half the inputs so the
     * cram_decode_slice_mt / cram_decode_slice_thread dispatch path exercises
     * cram_decode_estimate_sizes in a worker thread. */
    if (want_threads) {
        init_pool_once();
        if (g_pool.pool)
            hts_set_opt(in, HTS_OPT_THREAD_POOL, &g_pool);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse (matches reference harness behaviour). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* Drive the slice decoder.  This walks cram_get_bam_seq ->
     * cram_get_seq -> cram_next_slice -> cram_decode_slice_mt ->
     * cram_decode_slice -> cram_decode_estimate_sizes, where the RL/QS
     * data series sizing estimate is computed from untrusted fields. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}