/*  Variant-analysis harness for H6: cram_decode_slice_mt threaded path.
 *
 *  Root cause under test: cram_read_block allocates comp_size bytes for a RAW
 *  (method 0) block but keeps the file-supplied uncomp_size without checking
 *  uncomp_size == comp_size. Downstream consumers (embedded-ref md5,
 *  byte_array_stop, etc.) trust uncomp_size as the real buffer length and
 *  over-read.
 *
 *  This harness drives the SAME CRAM-v2 PoC dialect but with a thread pool
 *  attached to the htsFile (HTS_OPT_NTHREADS > 0) so decode goes through
 *  cram_decode_slice_mt -> hts_tpool_dispatch2 -> cram_decode_slice_thread
 *  -> cram_decode_slice in a worker thread, a route the single-threaded fix
 *  path may not cover.
 *
 *  Anchoring: it keeps the reference harness's bytes->API mapping exactly
 *  (raw (data,size) handed to hopen("mem:")), so the recorded PoC remains a
 *  valid seed. The only divergence is enabling threading before reading.
 */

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
#include "htslib/vcf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Carve one control byte from the fuzz input to pick the thread count,
     * but keep the whole input (including this prefix) as the CRAM payload so
     * the PoC still parses as a valid container. We do NOT re-encode: the
     * entire (data,size) is handed to hopen() verbatim, exactly as the
     * reference harness does. The thread count is derived without consuming
     * any bytes from the stream, so we always drive >0 threads to force the
     * cram_decode_slice_mt path. */
    int nthreads = 2 + (int)(data[size - 1] & 0x03); /* 2..5 threads */

    /* hopen("mem:") TAKES OWNERSHIP of the buffer we pass, and frees it in
     * hclose/hts_close. So this buffer must be heap-allocated and we must NOT
     * free it ourselves. */
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        /* hopen failed: ownership was NOT transferred, so we free it. */
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        /* hts_hopen failed before taking over memfile/copy; close memfile,
         * which frees the underlying buffer. Do not free copy ourselves. */
        hclose(memfile);
        return 0;
    }

    /* Attach a thread pool so CRAM decode flows through cram_decode_slice_mt
     * and cram_decode_slice_thread rather than the inline single-threaded
     * call. This is the H6 route. Must be set before reading records. */
    hts_set_opt(ht_file, HTS_OPT_NTHREADS, nthreads);

    if (ht_file->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(ht_file);
        if (hdr != NULL) {
            /* Force header parsing, matching the reference harness. */
            (void) sam_hdr_count_lines(hdr, "SQ");

            bam1_t *b = bam_init1();
            if (b != NULL) {
                /* Drive the threaded decode path: this pushes slices through
                 * cram_decode_slice_mt into the worker thread where the
                 * embedded-reference / RAW uncomp_size over-read in
                 * cram_decode_slice occurs. */
                int ret;
                int count = 0;
                while ((ret = sam_read1(ht_file, hdr, b)) >= 0) {
                    /* Bound work per input to keep execs/sec high. */
                    if (++count > 100000)
                        break;
                }
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    /* hts_close frees ht_file, its backing hFILE and the owned buffer. */
    hts_close(ht_file);
    return 0;
}