#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5: cram_decode_estimate_sizes.
 *
 * Route: same sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
 * cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice path as the
 * recorded PoC.  cram_decode_slice() calls cram_decode_estimate_sizes() at its
 * head to preallocate seqs_blk/qual_blk/name_blk from untrusted RL / read-length
 * data series.  An underestimate relative to the records actually decoded
 * produces out-of-bounds writes into those blocks.
 *
 * The anchored main input is driven exactly as the reference harness does:
 * the fuzz bytes are handed to hopen("mem:", ...) and then hts_hopen(), then
 * iterated with sam_read1().  We splice a fixed CRAM magic prefix onto the
 * front so the fuzzer starts inside the CRAM dialect, and leave the rest of the
 * bytes (num_records, RL/QS data series content, slice header fields) fully
 * owned by the fuzzer so it can make the estimate diverge from the real
 * decoded length.
 *
 * We deliberately do NOT install a thread pool here (that caused a SEGV in a
 * previous attempt); single-threaded decode runs cram_decode_slice directly
 * and reaches cram_decode_estimate_sizes just the same.
 */

static const uint8_t CRAM_MAGIC[6] = { 'C','R','A','M', 2, 0 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build the CRAM container in-harness: emit the fixed magic/version and
     * splice the fuzz bytes in after it, so the library takes the CRAM branch
     * immediately. If the fuzz input already starts with the CRAM magic (e.g.
     * the recorded PoC), use it verbatim to preserve the anchored mapping. */
    const uint8_t *buf = NULL;
    size_t buflen = 0;
    uint8_t *owned = NULL;

    if (size >= sizeof(CRAM_MAGIC) &&
        memcmp(data, CRAM_MAGIC, 4) == 0) {
        /* Already a CRAM stream (covers the seeded PoC): pass through
         * unchanged so the bytes-to-API mapping matches the reference. */
        owned = (uint8_t *)malloc(size ? size : 1);
        if (!owned)
            return 0;
        memcpy(owned, data, size);
        buf = owned;
        buflen = size;
    } else {
        /* Prepend the fixed CRAM magic so the fuzzer's mutated payload is
         * parsed as a CRAM container's body. */
        buflen = sizeof(CRAM_MAGIC) + size;
        owned = (uint8_t *)malloc(buflen ? buflen : 1);
        if (!owned)
            return 0;
        memcpy(owned, CRAM_MAGIC, sizeof(CRAM_MAGIC));
        if (size)
            memcpy(owned + sizeof(CRAM_MAGIC), data, size);
        buf = owned;
    }

    /* hopen does not take ownership of the buffer; hts_hopen does take
     * ownership of the hFILE. */
    hFILE *memfile = hopen("mem:", "rb:", buf, buflen);
    if (memfile == NULL) {
        free(owned);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        free(owned);
        return 0;
    }

    /* Only drive the sequence-data path (CRAM lives here). */
    if (ht_file->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(ht_file);
        if (hdr != NULL) {
            /* Force header parsing, as the reference harness does. */
            (void) sam_hdr_count_lines(hdr, "SQ");

            bam1_t *b = bam_init1();
            if (b != NULL) {
                int ret;
                long guard = 0;
                /* Iterate records: this drives cram_get_bam_seq ->
                 * cram_get_seq -> cram_next_slice -> cram_decode_slice ->
                 * cram_decode_estimate_sizes for each slice. */
                while ((ret = sam_read1(ht_file, hdr, b)) >= 0) {
                    if (++guard > 100000)
                        break;
                }
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(ht_file);
    free(owned);
    return 0;
}