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

/*
 * H3: cram_decode_slice_thread.
 *
 * The recorded PoC crashes in hts_md5_update, reached through
 * cram_decode_slice -> cram_decode_slice_mt -> cram_next_slice ->
 * cram_get_seq -> cram_get_bam_seq -> sam_read1, on the SINGLE-threaded
 * decode path (fd->pool == NULL, so cram_decode_slice_mt falls straight
 * back to cram_decode_slice).
 *
 * This harness forces the MULTI-threaded dispatch path by attaching a
 * thread pool to the htsFile with hts_set_threads() before the sam_read1
 * loop.  That makes fd->pool != NULL, so cram_decode_slice_mt dispatches
 * cram_decode_slice_thread, which in turn calls cram_decode_slice with the
 * SAME untrusted slice span/length fields.  The identical block-length
 * assumption that over-reads into hts_md5_update is therefore exercised on
 * the pooled-worker path, which the single-threaded PoC never touches.
 *
 * Bytes-to-API mapping is kept identical to the reference harness: the raw
 * fuzz bytes become the in-memory CRAM file via hopen("mem:",...) +
 * hts_hopen, so the recorded PoC remains a valid seed.  The number of
 * decode threads is carved from the first fuzz byte and NOT clamped to a
 * single "safe" value, so libFuzzer can explore 1..N worker configurations.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve the thread count from the first byte but keep the WHOLE file
     * intact: we do not strip or reinterpret any bytes, we just read one.
     * Range 1..8 gives a real pool while keeping per-input work bounded. */
    int nthreads = (int)(data[0] & 0x07) + 1;

    /* hopen does not take ownership of copy; hts_hopen does. */
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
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

    /* Only sequence data (SAM/BAM/CRAM) reaches cram_decode_slice. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* THE NEW ROUTE: attach a thread pool so the CRAM reader uses
     * cram_decode_slice_mt's dispatch path (fd->pool != NULL), driving
     * cram_decode_slice_thread rather than the direct call.  This is the
     * project function no accepted harness calls. */
    (void) hts_set_threads(in, nthreads);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* Drive the decode loop: every sam_read1 on a CRAM file pulls more
     * records / slices, each going through the pooled cram_decode_slice_mt
     * dispatch.  Bound iterations so a benign multi-slice file does not
     * stall the fuzzer. */
    int ret, iters = 0;
    while (iters++ < 100000 && (ret = sam_read1(in, hdr, b)) >= 0) {
        /* consume; no further processing needed to reach the decode path */
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}