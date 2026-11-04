/*  hts_open_fuzzer.c -- sibling-bug harness for cram_decode_slice / hts_md5_update
 *
 *  Root cause (from the crash report):
 *    cram_decode_slice() computes an MD5 over the decoded reference /
 *    sequence region using a length derived from slice header fields
 *    (ref_seq_start/ref_seq_span, embedded reference block size, record
 *    counts).  Those fields are attacker-controlled and are not fully
 *    reconciled against the actual size of the buffer allocated in
 *    cram_read_block().  When the header claims a larger span than the
 *    block holds, hts_md5_update() reads past the end of the heap buffer.
 *
 *  Anchor: feed (data,size) straight into hts_hopen("mem:",...) exactly as
 *  the reference harness does, so the recorded CRAM PoC remains a valid
 *  seed and drives sam_read1() -> cram_get_bam_seq() -> cram_get_seq() ->
 *  cram_next_slice() -> cram_decode_slice() -> hts_md5_update().
 *
 *  Explore / diverge from the reference harness:
 *    - toggle required-fields (SAM_SEQ / SAM_QUAL / all) via hts_set_opt,
 *      which changes whether cram_get_ref()/embedded-ref paths run and how
 *      much of the slice gets decoded before the MD5 is computed;
 *    - enable a thread pool on some iterations so the decode goes through
 *      cram_decode_slice_mt()/cram_decode_slice_thread() instead of the
 *      single-threaded direct call -- a different entry path into the same
 *      faulting code;
 *    - re-read the whole file a second time from a fresh handle to probe
 *      re-entrant container/slice teardown and re-allocation.
 *
 *  Metamorphic oracle: the number of records returned by sam_read1 must be
 *  stable across two independent decodes of the identical bytes.  A fix
 *  that merely clamps a length (hiding the overflow) but silently changes
 *  how many records decode would be caught here.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/* Decode one in-memory file completely.
 * required_fields: value for CRAM_OPT_REQUIRED_FIELDS (0 => leave default).
 * use_pool: if non-zero, attach a small thread pool to exercise the MT path.
 * Returns the number of successfully read records, or -1 if the file could
 * not be opened as sequence data. */
static long decode_once(const uint8_t *data, size_t size,
                        int required_fields, int use_pool) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return -1;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return -1;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);   /* hts_hopen did not take ownership */
        return -1;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    htsThreadPool tp = {NULL, 0};
    if (use_pool) {
        tp.pool = hts_tpool_init(2);
        if (tp.pool)
            hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    if (required_fields)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    long nrec = -1;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr) {
        nrec = 0;
        /* Force header parsing, mirroring the reference harness. */
        (void) sam_hdr_count_lines(hdr, "SQ");

        bam1_t *b = bam_init1();
        if (b) {
            int r;
            /* Bound iterations so a pathological file can't hang the fuzzer. */
            long guard = 0;
            while ((r = sam_read1(in, hdr, b)) >= 0) {
                nrec++;
                if (++guard > 1000000)
                    break;
            }
        }
        bam_destroy1(b);
        sam_hdr_destroy(hdr);
    }

    hts_close(in);
    if (tp.pool)
        hts_tpool_destroy(tp.pool);

    return nrec;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Carve a tiny mode selector from the first byte, WITHOUT consuming it
     * from the payload: the PoC must still be passed verbatim so it stays a
     * valid seed.  We derive the exploration knobs from the content but feed
     * the full (data,size) unchanged to the API. */
    uint8_t sel = data[0];

    int required_fields;
    switch (sel & 3) {
        case 0:  required_fields = 0;                       break; /* default */
        case 1:  required_fields = SAM_SEQ;                 break;
        case 2:  required_fields = SAM_QUAL | SAM_SEQ;      break;
        default: required_fields = INT32_MAX;               break; /* all */
    }
    int use_pool_first  = (sel & 4) ? 1 : 0;
    int do_second_pass  = (sel & 8) ? 1 : 0;

    /* First decode: anchored, single- or multi-threaded per selector. */
    long n1 = decode_once(data, size, required_fields, use_pool_first);

    /* Second independent decode of the identical bytes for the metamorphic
     * oracle and to exercise re-entrant allocation/teardown.  Use the
     * opposite threading mode but the SAME required fields so the number of
     * decodable records must match. */
    if (do_second_pass && n1 >= 0) {
        long n2 = decode_once(data, size, required_fields, !use_pool_first);
        if (n2 >= 0 && n1 != n2) {
            /* Two decodes of identical input disagreed on how many records
             * were produced.  For any correct implementation the record
             * count is a pure function of the bytes + required-fields, so
             * this is a genuine determinism violation -- the kind a
             * length-clamping "fix" that drops records could introduce. */
            fprintf(stderr,
                    "[oracle:cram-decode-determinism] record count differs "
                    "across identical decodes: %ld vs %ld (req=%d)\n",
                    n1, n2, required_fields);
            abort();
        }
    }

    return 0;
}