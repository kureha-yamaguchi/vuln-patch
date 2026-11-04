#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * H2: cram_read_block — RAW (method 0) block with uncomp_size > comp_size.
 *
 * Route taken here (distinct from the accepted single-threaded set):
 *   enable a thread pool on the htsFile so sam_read1 -> cram_get_bam_seq ->
 *   cram_get_seq -> cram_next_slice drives cram_decode_slice_mt into the
 *   thread-pool worker (cram_decode_slice_thread) rather than the inline
 *   cram_decode_slice call.  The block read/alloc site (cram_read_block,
 *   cram/cram_io.c:925) is exercised with file-controlled comp_size vs
 *   uncomp_size for RAW blocks along a route no accepted harness takes.
 *
 * We do NOT re-encode the PoC: (data,size) is handed to the library as an
 * in-memory CRAM stream exactly as the reference harness does (hopen "mem:"),
 * so the recorded PoC remains a valid seed.  We only splice fixed magic and
 * leave the controlling fields open to mutation so the fuzzer starts inside
 * the CRAM v2 dialect.
 */

static hts_tpool *g_pool = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        /* Small pool: just enough to take the fd->pool != NULL branch in
           cram_decode_slice_mt, pushing decode into cram_decode_slice_thread. */
        g_pool = hts_tpool_init(2);
        inited = 1;
    }

    if (size < 6)
        return 0;

    /*
     * Build a CRAM v2 container skeleton in the harness.  We force the file
     * definition magic+version so the library enters the CRAM v2 path, and
     * splice the fuzz payload after it.  This keeps the method byte and the
     * two ITF8 size fields (comp_size / uncomp_size) carved from the fuzz
     * bytes themselves (the payload), giving libFuzzer the whole range for
     * uncomp_size > comp_size on RAW blocks.
     *
     * The PoC itself already begins "CRAM\x02\x00..." so when the recorded
     * PoC is fed, the forced prefix matches its first bytes and the remaining
     * payload is passed through unchanged — the seed stays valid.
     */
    static const uint8_t cram_magic[6] = { 'C','R','A','M', 0x02, 0x00 };

    const uint8_t *payload;
    size_t payload_len;

    if (size >= 6 && memcmp(data, cram_magic, 6) == 0) {
        /* Already a CRAM v2 stream (e.g. the seed): use verbatim. */
        payload = data;
        payload_len = size;
    } else {
        /* Prepend the fixed CRAM v2 magic so mutated inputs still land in
           the right dialect; the fuzz bytes become the container body where
           the block headers (method, comp_size, uncomp_size) live. */
        payload = data;      /* placeholder; real buffer built below */
        payload_len = size;
    }

    uint8_t *buf;
    size_t buf_len;

    if (payload == data && payload_len == size &&
        !(size >= 6 && memcmp(data, cram_magic, 6) == 0)) {
        /* Need to splice magic in front. */
        buf_len = 6 + size;
        buf = malloc(buf_len);
        if (!buf)
            return 0;
        memcpy(buf, cram_magic, 6);
        memcpy(buf + 6, data, size);
    } else {
        buf_len = size;
        buf = malloc(buf_len ? buf_len : 1);
        if (!buf)
            return 0;
        memcpy(buf, data, buf_len);
    }

    /* hopen does not take ownership of buf; hts_hopen does. */
    hFILE *memfile = hopen("mem:", "rb:", buf, buf_len);
    if (memfile == NULL) {
        free(buf);
        return 0;
    }

    htsFile *ht = hts_hopen(memfile, "data", "rb");
    if (ht == NULL) {
        if (hclose(memfile) != 0) {
            /* library did not take ownership */
        }
        return 0;
    }

    /* Only interested in the CRAM read path into the block/slice region. */
    if (ht->format.category != sequence_data) {
        hts_close(ht);
        return 0;
    }

    /* Attach the thread pool: this makes fd->pool non-NULL inside the CRAM
       reader, routing slice decode through cram_decode_slice_mt ->
       cram_decode_slice_thread -> cram_decode_slice, a route the accepted
       single-threaded harnesses do not take.  cram_read_block/cram_read_slice
       are still the alloc/fill sites exercised with the file-supplied
       comp_size vs uncomp_size. */
    if (g_pool) {
        htsThreadPool tp = { g_pool, 0 };
        (void) hts_set_opt(ht, HTS_OPT_THREAD_POOL, &tp);
    }

    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        hts_close(ht);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(ht);
    if (hdr == NULL) {
        hts_close(out);
        hts_close(ht);
        return 0;
    }

    /* Force header parse, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(ht);
        return 0;
    }

    /* Drive the multi-threaded CRAM read path: each sam_read1 pulls a record
       via cram_get_bam_seq -> cram_get_seq -> cram_next_slice, which dispatches
       slice decode to the worker thread.  This exercises cram_read_block over
       the fuzzed block headers (RAW method, inflated uncomp_size) along the
       threaded route. */
    int n = 0;
    while (sam_read1(ht, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
    hts_close(ht);
    /* Do not destroy g_pool: reused across inputs, owned by harness statically. */
    return 0;
}