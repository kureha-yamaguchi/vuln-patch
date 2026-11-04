#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H6: cram_byte_array_stop_decode_block route probe.
 *
 * Root cause under study: cram_decode_slice trusts length/span fields from
 * slice & compression headers against the actual size of heap blocks that
 * supply bytes (reference block, external data-series blocks).  H6 is the
 * parallel BYTE_ARRAY_STOP codec path (cram_byte_array_stop_decode_block)
 * which copies from an external content block bounded only on b->uncomp_size
 * and out->alloc -- the same "trust the block length" assumption on a
 * different block.
 *
 * NEW ROUTE opened here vs the accepted set:
 *   - hts_set_threads() -> forces the multi-threaded decode dispatch
 *     (cram_decode_slice_mt -> thread pool -> cram_decode_slice_thread ->
 *      cram_decode_slice -> cram_decode_seq -> BYTE_ARRAY_STOP codec),
 *     a path the single-threaded accepted harnesses do not drive.
 *   - a metamorphic oracle: decoding the SAME container single-threaded vs
 *     multi-threaded must yield the same number of successfully decoded
 *     records.  Any correct implementation satisfies this; a divergence that
 *     is not merely "both error out" is a genuine bug (not just a crash).
 *
 * The fuzzer's first seed is the recorded CRAM PoC.  We keep the PoC bytes-to
 * API mapping identical to the reference harness (raw (data,size) into an
 * in-memory hFILE), so the PoC stays valid and its compression-header codec
 * map / external block sizes remain fully fuzzable (not clamped).
 */

/* Count decodable records from an in-memory CRAM/SAM stream.
 * nthreads == 0 -> single-threaded; >0 -> use a shared thread pool.
 * Returns number of records read (>=0) or -1 if the stream could not be
 * opened / header could not be read. */
static long decode_count(const uint8_t *data, size_t size,
                         int nthreads, htsThreadPool *tp) {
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
        hclose(memfile);
        return -1;
    }

    /* Only interested in the CRAM/SAM (sequence) decode region. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    if (nthreads > 0 && tp) {
        /* NEW route: wire the shared thread pool so CRAM slice decode
         * dispatches through cram_decode_slice_mt into worker threads. */
        hts_set_opt(in, HTS_OPT_THREAD_POOL, tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return -1;
    }

    /* Force header parsing, matching reference behaviour. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return -1;
    }

    long nrec = 0;
    int r;
    /* Cap iterations so a pathological container cannot stall the fuzzer. */
    while (nrec < 100000 && (r = sam_read1(in, hdr, b)) >= 0) {
        nrec++;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return nrec;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /* Anchor: the recorded PoC and its mutations start with the CRAM magic
     * ("CRAM\x02\x00" / "\x03\x00").  We do NOT overwrite the fuzz bytes; we
     * only pass them through unchanged so the compression-header codec map
     * (which may select E_BYTE_ARRAY_STOP) and external block sizes stay
     * fully under fuzzer control.  Reaching the right dialect is already
     * seeded by the PoC. */

    /* Route A (single-threaded) -- drives cram_decode_slice directly and the
     * BYTE_ARRAY_STOP codec path in the main thread. */
    long n_single = decode_count(data, size, 0, NULL);

    /* Route B (multi-threaded) -- NEW: dispatches slice decode through
     * cram_decode_slice_mt / cram_decode_slice_thread.  A fix applied only to
     * the single-thread call site would leave the span/block-size and
     * byte-array-stop overflow reachable here. */
    htsThreadPool tp = {NULL, 0};
    tp.pool = hts_tpool_init(2);
    long n_multi = -1;
    if (tp.pool) {
        n_multi = decode_count(data, size, 2, &tp);
        hts_tpool_destroy(tp.pool);
    }

    /* Metamorphic oracle: if BOTH routes opened the stream and fully decoded
     * it (neither hit the iteration cap, neither errored at open), the number
     * of records they yield must agree -- thread count must not change the
     * logical contents of a CRAM file.  Only report when both sides produced
     * a concrete, non-capped count, to avoid false positives on inputs the
     * library legitimately rejects or truncates differently mid-stream. */
    if (n_single >= 0 && n_multi >= 0 &&
        n_single < 100000 && n_multi < 100000 &&
        n_single != n_multi) {
        fprintf(stderr,
                "[oracle:cram_mt_record_count] single-threaded decode yielded "
                "%ld records but multi-threaded decode yielded %ld for the "
                "same CRAM input\n",
                n_single, n_multi);
        abort();
    }

    return 0;
}