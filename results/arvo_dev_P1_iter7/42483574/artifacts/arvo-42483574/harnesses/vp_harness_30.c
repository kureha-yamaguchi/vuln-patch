#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/* Multi-threaded CRAM decode route.
 *
 * The accepted harnesses drive cram_get_bam_seq / cram_decode_slice via the
 * single-threaded inline path (fd->pool == NULL in cram_decode_slice_mt).
 * Here we attach a real thread pool to the htsFile so that the SAME PoC bytes
 * reach cram_decode_slice through the thread-pool dispatch path:
 *
 *   sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
 *     -> cram_decode_slice_mt  (fd->pool != NULL)
 *       -> hts_tpool_dispatch2 -> cram_decode_slice_thread
 *         -> cram_decode_slice -> hts_md5_update
 *
 * This is a distinct call sequence (HTS_OPT_THREAD_POOL + worker-thread
 * decode) that no accepted harness exercises, while still driving the
 * untrusted-uncomp_size RAW-block defect through the md5 update site.
 */

static htsThreadPool g_tpool = { NULL, 0 };

static void init_pool(void) {
    if (!g_tpool.pool) {
        g_tpool.pool = hts_tpool_init(2);
        g_tpool.qsize = 0;
    }
}

static void drain_sam(htsFile *in) {
    if (!in)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    /* Force header parsing. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Drive the multi-threaded CRAM decode path record by record. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_pool();
    if (!g_tpool.pool)
        return 0;

    /* hopen takes ownership of this buffer (freed by hts_close/hclose). */
    uint8_t *copy = (uint8_t *)malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        /* hts_hopen failed: memfile (and its buffer) still owned by us. */
        hclose(memfile);
        return 0;
    }

    /* Attach the shared thread pool: this flips fd->pool != NULL for CRAM,
       taking cram_decode_slice_mt down the hts_tpool_dispatch2 /
       cram_decode_slice_thread route rather than the inline call. */
    (void) hts_set_opt(ht_file, HTS_OPT_THREAD_POOL, &g_tpool);

    if (ht_file->format.category == sequence_data) {
        drain_sam(ht_file);
    }

    /* hts_close frees ht_file, memfile and the owned buffer. */
    hts_close(ht_file);
    return 0;
}