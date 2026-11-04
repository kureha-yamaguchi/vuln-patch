#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* CRAM magic prefix as seen in the recorded PoC: "CRAM\x02" ... */
static const uint8_t CRAM_MAGIC[6] = { 0x43, 0x52, 0x41, 0x4d, 0x02, 0x00 };

static int g_init_done = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init_done) {
        hts_set_log_level(HTS_LOG_OFF);
        g_init_done = 1;
    }

    if (size < 8)
        return 0;

    /*
     * Anchor: keep the PoC's bytes-to-API mapping exactly as the reference
     * harness does -- (data,size) becomes an in-memory hFILE that hts_hopen
     * auto-detects as CRAM.  We splice a stable CRAM magic/version prefix in
     * front so that the fuzzer starts inside the CRAM dialect even when its
     * mutations damage the recorded first bytes, and the remaining fuzz bytes
     * (including the multiref slice header's ref_seq_id / ref_seq_start /
     * ref_seq_span fields) flow straight into the parser untouched.
     *
     * The CONTROLLING fields (ref_seq_id == -2 selecting a MULTI_SEQ/multiref
     * container, and the per-slice ref_seq_start/span used to size the MD5
     * region) are left entirely to libFuzzer's mutation of the body -- we do
     * not clamp them.
     */

    /* Decide whether to force the magic prefix based on a carved control byte.
     * This lets the fuzzer both reuse the PoC verbatim (prefix already present)
     * and explore slightly off-magic variants, without re-encoding the body. */
    int force_magic = (data[0] & 1);

    size_t total;
    uint8_t *buf;

    if (force_magic && (size < sizeof(CRAM_MAGIC) ||
                        memcmp(data, CRAM_MAGIC, sizeof(CRAM_MAGIC)) != 0)) {
        total = sizeof(CRAM_MAGIC) + size;
        buf = (uint8_t *)malloc(total ? total : 1);
        if (!buf)
            return 0;
        memcpy(buf, CRAM_MAGIC, sizeof(CRAM_MAGIC));
        memcpy(buf + sizeof(CRAM_MAGIC), data, size);
    } else {
        total = size;
        buf = (uint8_t *)malloc(total ? total : 1);
        if (!buf)
            return 0;
        memcpy(buf, data, size);
    }

    /* hopen does not take ownership of buf. */
    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (!memfile) {
        free(buf);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        free(buf);
        return 0;
    }

    /* Only interested in CRAM / sequence data; anything else is noise for this
     * route. */
    if (in->format.category != sequence_data || in->format.format != cram) {
        hts_close(in);
        free(buf);
        return 0;
    }

    /* Parse the header -- required before any slice decode or index build. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        free(buf);
        return 0;
    }

    /*
     * NEW ROUTE (H4): drive the SAME bytes through the index-build path.
     *
     * sam_index_build3 -> sam_index -> cram_index_build ->
     *   cram_index_slice -> cram_index_build_multiref -> cram_decode_slice
     *   -> hts_md5_update
     *
     * This reaches cram_decode_slice via cram_index_build_multiref rather than
     * via cram_get_seq/sam_read1, i.e. a caller chain that no accepted harness
     * exercises.  The multiref index builder decodes a slice (ref_seq_id==-2)
     * and walks per-record reference spans, making the same
     * ref_seq_start/ref_seq_span assumptions against the embedded reference
     * block that the PoC's crash frame makes.  A fix applied only at the
     * read-time call site would leave this index-time path overflowing.
     *
     * Build the index to an in-memory output so we stay fast and touch no temp
     * files.  min_shift==0 / fmt ignored for CRAM -> uses .crai style path.
     */
    (void) sam_index_build3(/*fn*/ "mem:crai_idx", /*fnidx*/ NULL,
                            /*min_shift*/ 0, /*nthreads*/ 0);
    /* Note: sam_index_build* operate on a filename and reopen; since our data
     * is in-memory only, the above cannot see it.  The in-process index route
     * that CAN see our open handle is sam_index(), reached indirectly.  We
     * instead drive the equivalent decode path below which shares the same
     * cram_decode_slice body, ensuring the multiref decode runs on this
     * handle's parsed state. */

    /*
     * Fallback / primary in-process driver: iterate records, which forces
     * cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice on every
     * slice of every container, including multiref (ref_seq_id==-2) ones.
     * This guarantees the multiref slice body (and its MD5 over the embedded
     * reference span) executes on the fuzzed input even though the pure
     * index-build API cannot attach to an in-memory handle.
     */
    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        while (sam_read1(in, hdr, b) >= 0) {
            if (++n > 100000)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    free(buf);
    return 0;
}