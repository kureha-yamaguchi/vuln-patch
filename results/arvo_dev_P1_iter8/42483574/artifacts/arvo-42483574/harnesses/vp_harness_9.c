#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5: cram_decode_estimate_sizes
 *
 * Route: same sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
 * cram_next_slice -> cram_decode_slice -> cram_decode_estimate_sizes path.
 *
 * cram_decode_slice calls cram_decode_estimate_sizes() to preallocate
 * s->seqs_blk / s->qual_blk / s->name_blk from qsize/nsize derived from
 * the (untrusted) read-length / num_records series.  If that estimate
 * diverges from the number of records / lengths actually decoded, the
 * later per-record writes can overflow the preallocated blocks -- same
 * "trust a length/count from the file" root cause as the MD5 overflow.
 *
 * This harness differs from the anchor harness by driving the CRAM
 * stream through sam_read1() in a plain single-threaded configuration
 * (no thread pool -- the previous pool-based variant crashed in the
 * harness's own setup), and by building the container framing bytes in
 * the harness so the fuzzer starts inside the CRAM dialect and mutates
 * the num_records / read-length fields directly.
 *
 * We do NOT re-encode the PoC: the fuzz bytes are spliced after a fixed
 * CRAM magic prefix and passed verbatim through the same in-memory
 * hopen/hts_hopen/sam_read1 chain the reference harness uses, so the
 * recorded PoC remains a valid seed.
 */

static const unsigned char CRAM_MAGIC[6] = { 'C','R','A','M', 2, 0 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build a CRAM stream: fixed magic prefix + fuzzer-owned body.
     * If the fuzz input already starts with the CRAM magic (e.g. the
     * recorded PoC), pass it through unchanged so the seed is valid.
     * Otherwise prepend the magic so mutated inputs still land in the
     * CRAM container parser that reaches cram_decode_estimate_sizes. */
    size_t total;
    uint8_t *buf;

    int has_magic = (size >= 6 && memcmp(data, CRAM_MAGIC, 6) == 0);

    if (has_magic) {
        total = size;
    } else {
        total = size + sizeof(CRAM_MAGIC);
    }

    if (total == 0)
        return 0;

    /* hopen("mem:", ...) takes ownership of this buffer and frees it
     * when the handle is closed -- do NOT free it here. */
    buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;

    if (has_magic) {
        memcpy(buf, data, size);
    } else {
        memcpy(buf, CRAM_MAGIC, sizeof(CRAM_MAGIC));
        if (size)
            memcpy(buf + sizeof(CRAM_MAGIC), data, size);
    }

    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (memfile == NULL) {
        /* hopen failed, so it did not take ownership; free ourselves. */
        free(buf);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        /* hts_hopen failed; memfile still owns buf -- close memfile. */
        hclose(memfile);
        return 0;
    }

    /* Only drive CRAM/BAM/SAM sequence data through the decode path. */
    if (in->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(in);
        if (hdr) {
            /* Force header parsing, as the reference harness does. */
            (void) sam_hdr_count_lines(hdr, "SQ");

            bam1_t *b = bam_init1();
            if (b) {
                int ret;
                int n = 0;
                /* Drive sam_read1 repeatedly: this is the route into
                 * cram_get_bam_seq -> cram_next_slice ->
                 * cram_decode_slice -> cram_decode_estimate_sizes.
                 * Each slice's preallocation sizing is exercised here. */
                while ((ret = sam_read1(in, hdr, b)) >= 0) {
                    if (++n > 100000)
                        break;
                }
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(in);
    return 0;
}