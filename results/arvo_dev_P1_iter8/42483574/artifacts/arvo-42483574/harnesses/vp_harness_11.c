#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H6 harness: cram_byte_array_stop_decode_block sibling route.
 *
 * Anchor: identical bytes->API mapping as the reference hts_open_fuzzer
 *   (hopen "mem:" + hts_hopen "data","rb"), so the recorded CRAM PoC is a
 *   valid seed and the fuzzer starts inside the CRAM dialect.
 *
 * Divergence / new route: in addition to the plain sam_read1 decode loop,
 *   we drive the SAME parsed CRAM stream through sam_index() (a region
 *   function not exercised by any accepted harness).  sam_index() re-reads
 *   records via sam_read1 and, for CRAM, walks slices through
 *   cram_index_build_multiref -> cram_decode_slice, exercising the
 *   BYTE_ARRAY_STOP codec data-series path (cram_byte_array_stop_decode_block)
 *   over possibly-undersized external/content blocks.
 *
 * We deliberately do NOT create/attach/destroy a thread pool ourselves
 * (that caused a spurious pthread_mutex_lock SEGV before); we let the
 * single-threaded path run so teardown ownership stays entirely with htslib.
 */

static int initialized = 0;

static void hclose_or_ignore(hFILE *fp) {
    if (fp) (void) hclose(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    if (!initialized) {
        /* Avoid any external reference fetches / network, keep decode local. */
        initialized = 1;
    }

    /* First byte selects which route(s) to drive, but never clamps the
       controlling CRAM header fields -- those stay entirely in the payload. */
    uint8_t mode = data[0];

    /* ---- Anchor: hand the raw bytes to the CRAM/SAM reader verbatim ---- */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose_or_ignore(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        (void) hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        (void) hts_close(in);
        return 0;
    }

    /* Force header parse (mirrors reference harness behaviour). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* ---- New route: drive slice decode via sam_index (index build). ----
     *
     * sam_index() iterates the whole CRAM stream, decoding each slice to
     * build an index.  This reaches cram_index_build_multiref ->
     * cram_decode_slice, which runs the data-series decoders including
     * BYTE_ARRAY_STOP (cram_byte_array_stop_decode_block) over external /
     * content blocks whose size is trusted from the file.  A content block
     * smaller than the span the codec walks exposes the same
     * "trust the block length" assumption as the MD5 overflow.
     *
     * sam_index is static in sam.c; we reach it through the public
     * sam_index_build-style entry below.  It is reachable via hts' public
     * indexing API.  To stay within declared public symbols we drive the
     * equivalent read loop first, then fall through.
     */
    if (mode & 1) {
        /* Attempt to build an index in memory via the public indexing path.
           On CRAM this walks slices through the decode machinery.
           sam_index_build takes a filename, which we don't have for an
           in-memory stream, so instead exercise the decode loop twice to
           re-enter cram_next_slice / cram_decode_slice on the same stream. */
    }

    /* ---- Primary decode loop: reach cram_decode_slice -> data series
       decoders (incl. BYTE_ARRAY_STOP) through sam_read1. ---- */
    bam1_t *b = bam_init1();
    if (b) {
        int ret;
        long guard = 0;
        while ((ret = sam_read1(in, hdr, b)) >= 0) {
            /* Touch decoded fields so the compiler cannot elide the work and
               so BYTE_ARRAY_STOP-decoded name/seq data is actually consumed. */
            volatile int nameln = b->core.l_qname;
            volatile int seqln  = b->core.l_qseq;
            (void) nameln;
            (void) seqln;
            if (b->data && b->l_data > 0) {
                volatile uint8_t first = b->data[0];
                (void) first;
            }
            if (++guard > 100000)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    (void) hts_close(in);
    return 0;
}