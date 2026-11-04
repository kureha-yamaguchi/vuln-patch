/*  test/fuzz/hts_open_fuzzer.c -- sibling-bug harness for the CRAM slice
    MD5 heap-buffer-overflow in cram_decode_slice -> hts_md5_update.

    Root cause (from the crash report): cram_decode_slice computes an MD5
    over reference / sequence bytes (via md5_print / hts_md5_update at
    cram/cram_decode.c:2292) using a length taken from the slice header
    (ref_seq_span / ref range) that is not validated against the actual
    size of the block buffer allocated by cram_read_block
    (cram/cram_io.c:951, reached through cram_read_slice). When the
    declared span exceeds the real block length, hts_md5_update reads past
    the end of the heap buffer.

    To exercise this we must drive the public SAM/CRAM reader all the way
    into cram_decode_slice. The public route is:
        hts_hopen -> sam_hdr_read -> sam_read1 -> cram_get_bam_seq
                  -> cram_get_seq -> cram_next_slice -> cram_decode_slice_mt
                  -> cram_decode_slice -> hts_md5_update

    We keep the reference harness's exact bytes->API mapping (hopen "mem:"
    then hts_hopen) so the recorded CRAM PoC remains a valid seed, and we
    diverge by (a) exhaustively draining sam_read1 and (b) optionally
    re-running the decode with a thread pool attached so the alternate
    cram_decode_slice_mt / cram_decode_slice_thread path is also hit for
    the SAME parsed slice state.  */

#include <config.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/* Drive one opened htsFile through the full SAM/CRAM read path.
 * Requiring all fields forces reference / sequence reconstruction and
 * hence the MD5 verification path inside cram_decode_slice. */
static void drive_sam(htsFile *in, int use_threads, htsThreadPool *tp) {
    if (!in)
        return;

    /* Force reconstruction of SEQ/QUAL/AUX so the MD5 code path in
     * cram_decode_slice is actually taken. */
    if (hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, INT_MAX) != 0) {
        /* non-fatal; keep going */
    }

    if (use_threads && tp) {
        (void) hts_set_opt(in, HTS_OPT_THREAD_POOL, tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header parsing, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Drain every record. This walks all slices/containers via
     * cram_next_slice -> cram_decode_slice[_mt], repeatedly entering the
     * MD5 verification code for each slice. */
    long guard = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        /* Touch the decoded record so the decode isn't dead-code eliminated. */
        volatile int32_t t = b->core.tid;
        (void) t;
        if (++guard > (1L << 20))
            break; /* paranoia against pathological loops */
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

#include <limits.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Pass 1: single-threaded, preserves PoC bytes->API mapping ---- */
    {
        uint8_t *copy = malloc(size);
        if (copy == NULL)
            return 0;
        memcpy(copy, data, size);

        hFILE *memfile = hopen("mem:", "rb:", copy, size);
        if (memfile == NULL) {
            free(copy);
        } else {
            htsFile *ht_file = hts_hopen(memfile, "data", "rb");
            if (ht_file == NULL) {
                hclose(memfile); /* ignore error in fuzzer */
            } else {
                if (ht_file->format.category == sequence_data)
                    drive_sam(ht_file, 0, NULL);
                hts_close(ht_file);
            }
        }
    }

    /* ---- Pass 2: same bytes, but with a thread pool so the alternate
     * cram_decode_slice_mt / cram_decode_slice_thread dispatch path runs
     * over the identical slice state. This exercises the same root-cause
     * MD5 overflow through a different call path (sibling path). ---- */
    {
        uint8_t *copy2 = malloc(size);
        if (copy2 == NULL)
            return 0;
        memcpy(copy2, data, size);

        hFILE *memfile2 = hopen("mem:", "rb:", copy2, size);
        if (memfile2 == NULL) {
            free(copy2);
            return 0;
        }

        htsFile *ht_file2 = hts_hopen(memfile2, "data", "rb");
        if (ht_file2 == NULL) {
            hclose(memfile2);
            return 0;
        }

        if (ht_file2->format.category == sequence_data) {
            htsThreadPool tp = { NULL, 0 };
            tp.pool = hts_tpool_init(2);
            if (tp.pool) {
                drive_sam(ht_file2, 1, &tp);
                hts_close(ht_file2);
                hts_tpool_destroy(tp.pool);
            } else {
                drive_sam(ht_file2, 0, NULL);
                hts_close(ht_file2);
            }
        } else {
            hts_close(ht_file2);
        }
    }

    return 0;
}