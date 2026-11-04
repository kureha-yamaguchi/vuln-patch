#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <config.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"
#include "htslib/thread_pool.h"

/*
 * Sibling-route harness for the cram_decode_slice -> hts_md5_update
 * heap-buffer-overflow.  The accepted harnesses drive the CRAM decode
 * single-threaded (or with a pool but through the generic view loop).
 * This harness opens a NEW route: it attaches a real hts thread pool to
 * the htsFile via hts_set_opt(HTS_OPT_THREAD_POOL), forcing the
 * multi-threaded slice decode path (cram_decode_slice_mt ->
 * cram_decode_slice_thread -> cram_decode_slice) and dispatch through
 * the thread pool queue, then reads records with sam_read1.
 *
 * The same PoC bytes are fed to hts_hopen exactly as the reference
 * harness does (mem: hFILE, no re-encoding), so the recorded seed stays
 * valid; the divergence is the threaded decode path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        hclose(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* New route: attach a real thread pool to force the MT decode path. */
    htsThreadPool tpool = { NULL, 0 };
    tpool.pool = hts_tpool_init(2);
    tpool.qsize = 0;
    if (tpool.pool) {
        if (hts_set_opt(in, HTS_OPT_THREAD_POOL, &tpool) != 0) {
            hts_tpool_destroy(tpool.pool);
            tpool.pool = NULL;
        }
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        if (tpool.pool)
            hts_tpool_destroy(tpool.pool);
        return 0;
    }

    /* Force header parsing, same as reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b) {
        int ret;
        long n = 0;
        while ((ret = sam_read1(in, hdr, b)) >= 0) {
            if (++n > 100000)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    if (tpool.pool)
        hts_tpool_destroy(tpool.pool);
    return 0;
}