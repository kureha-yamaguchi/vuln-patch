#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

static void hts_close_quiet(htsFile *f) {
    if (f) hts_close(f);
}

/*
 * Open the fuzzed bytes as an hts file (same bytes->API mapping as the
 * reference harness: mem: hFILE, no re-encoding, no length prefix) and
 * then drive the CRAM decode region along routes the accepted harnesses
 * do NOT take:
 *
 *   1) sam_index_build3() -> sam_index() -> cram_index_build_multiref()
 *      -> cram_decode_slice() -> hts_md5_update            (NEW route-in)
 *
 *   2) a SAM_SEQ|SAM_AUX required-fields read loop, forcing the reference
 *      / MD5 verification branch in cram_decode_slice.
 *
 * Reaching cram_decode_slice via the index builder is the sibling route:
 * it decodes full slices for the multiref index yet is an entirely
 * different caller than the normal cram_next_slice() read path, so if the
 * fix only hardened the read path it is still exposed here.
 */
static htsFile *open_mem(const uint8_t *data, size_t size) {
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
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return NULL;
    }
    return fp;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Route 1: index build path into cram_decode_slice via sam_index(). */
    {
        htsFile *fp = open_mem(data, size);
        if (fp) {
            if (fp->format.category == sequence_data) {
                /* Force full-field decoding so the SEQ/MD5 branch runs. */
                hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS,
                            SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RGAUX);

                sam_hdr_t *hdr = sam_hdr_read(fp);
                if (hdr) {
                    /* Drive the uncovered sam_index()/cram_index_build_multiref
                     * route, which internally decodes slices (and thus can
                     * reach cram_decode_slice -> hts_md5_update) along a
                     * caller distinct from the normal read loop. The output
                     * index path is irrelevant; we only care about the decode
                     * side-effects on the fuzzed CRAM bytes. */
                    (void) sam_index_build3(fp, "/dev/null", NULL, 0);
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close_quiet(fp);
        }
    }

    /* Route 2: a plain read loop but with multi-threaded CRAM decoding
     * enabled, exercising cram_decode_slice_mt / cram_decode_slice_thread
     * dispatch with required SEQ fields forcing the MD5 verify branch. */
    {
        htsFile *fp = open_mem(data, size);
        if (fp) {
            if (fp->format.category == sequence_data) {
                hts_tpool *pool = hts_tpool_init(2);
                if (pool) {
                    htsThreadPool tp;
                    tp.pool = pool;
                    tp.qsize = 0;
                    hts_set_opt(fp, HTS_OPT_THREAD_POOL, &tp);
                }
                hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS,
                            SAM_SEQ | SAM_QUAL | SAM_AUX);

                sam_hdr_t *hdr = sam_hdr_read(fp);
                if (hdr) {
                    bam1_t *b = bam_init1();
                    if (b) {
                        int n = 0;
                        while (sam_read1(fp, hdr, b) >= 0) {
                            if (++n > 100000)
                                break;
                        }
                        bam_destroy1(b);
                    }
                    sam_hdr_destroy(hdr);
                }
                if (pool)
                    hts_tpool_destroy(pool);
            }
            hts_close_quiet(fp);
        }
    }

    return 0;
}