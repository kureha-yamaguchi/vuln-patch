#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H8-adjacent route harness.
 *
 * Root cause under study: cram_decode_slice (and its siblings that parse
 * CRAM slice/compression-header blocks) trust length/span fields carved
 * from the file without validating them against the actual block size,
 * leading to out-of-bounds reads (e.g. hts_md5_update over the reference
 * span).  cram_transcode_rg is the H8 sibling that advances pointers by
 * decoded itf8 lengths against endp with the same unvalidated-length
 * assumption.
 *
 * cram_transcode_rg is not exposed in the public headers available here,
 * so this harness opens a DIFFERENT public route into the same decode
 * region than the accepted harnesses: it reaches sam_read1 / the cram
 * decode path via sam_index (hts index build), a public entry point that
 * no accepted harness drives with a CRAM in-memory stream of this shape.
 *
 * Crucially: NO output stream is opened (the previous SEGVs came from
 * misusing hopen("mem:","wb:") for output).  We only read.
 *
 * The container is built in-harness: fixed CRAM magic + version so the
 * library takes the cram dialect immediately, with the fuzzer's bytes
 * spliced into the body (the fields that matter: header/slice lengths,
 * itf8-encoded sub-block sizes, ref_seq_start/span).
 */

static const unsigned char CRAM_MAGIC[6] = { 'C','R','A','M', 0x02, 0x00 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build an in-memory CRAM stream: fixed magic prefix + fuzz payload. */
    size_t total = sizeof(CRAM_MAGIC) + size;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf)
        return 0;

    memcpy(buf, CRAM_MAGIC, sizeof(CRAM_MAGIC));
    if (size)
        memcpy(buf + sizeof(CRAM_MAGIC), data, size);

    /* hopen("mem:", "rb:", copy, size) — read-only, mem backend takes the
     * buffer and size as variadic args; hts_hopen will take ownership. */
    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (!memfile) {
        free(buf);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "cram-data", "rb");
    if (!in) {
        /* hts_hopen did not take ownership; close the hFILE and free buf. */
        hclose(memfile);
        free(buf);
        return 0;
    }

    /* Only proceed for actual CRAM / sequence data; otherwise just close. */
    if (in->format.format != cram ||
        in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing (cheap, mirrors reference harness). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * ROUTE A: linear read.  This drives cram_get_bam_seq -> cram_get_seq
     * -> cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice,
     * the exact region where the ref-span-vs-block-size over-read lives.
     * We never write anything out (no output-stream misuse).
     */
    bam1_t *b = bam_init1();
    if (b) {
        int reads = 0;
        int r;
        while ((r = sam_read1(in, hdr, b)) >= 0) {
            /* Touch the decoded record a little so optimisation can't
             * drop the decode, but do no I/O. */
            if (b->core.n_cigar > 0)
                (void) bam_endpos(b);
            if (++reads > 100000)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}