#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5 route: drive a crafted CRAM input through the read -> (CRAM) write
 * transcode path.  The SAM/CRAM *write* side (sam_write1 into a CRAM output)
 * re-encodes the records that were decoded from the fuzzed input, exercising
 * cram_decode_compression_header and the block-size-trusting consumers over
 * blocks whose uncomp_size may exceed comp_size (the H5 root cause), via a
 * public API path (CRAM output writer) that the accepted harnesses do not use.
 *
 * We keep the PoC's bytes-to-API mapping intact: (data,size) is handed to
 * hopen("mem:",...) exactly as the reference harness does, so the recorded
 * CRAM PoC remains a valid seed.  We then diverge by writing to a CRAM
 * output (forcing the transcode/encode machinery) instead of /dev/null SAM.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        done = 1;
        /* nothing global required; hts self-initialises */
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 4)
        return 0;

    /* Replicate the reference harness input construction exactly so the
     * recorded PoC seeds this harness correctly. hopen does NOT take
     * ownership of copy; hts_hopen does. */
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
        if (hclose(memfile) != 0) {
            /* library failed to close borrowed handle; still free copy */
        }
        free(copy);
        return 0;
    }

    /* Only interested in sequence data (SAM/BAM/CRAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing, as reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * Open a CRAM output in memory.  Writing decoded records back out as CRAM
     * drives the encode/transcode-adjacent machinery (compression header
     * handling, block construction) over data derived from the fuzzed input,
     * a distinct route from the /dev/null SAM writer used by prior harnesses.
     */
    uint8_t *outbuf = NULL;
    size_t outlen = 0;
    hFILE *omem = hopen("mem:", "wb:", &outbuf, &outlen);
    htsFile *out = NULL;
    if (omem) {
        out = hts_hopen(omem, "out", "wc"); /* "wc" = write CRAM */
        if (!out) {
            if (hclose(omem) != 0) {
                /* ignore */
            }
            omem = NULL;
        }
    }

    if (out) {
        if (sam_hdr_write(out, hdr) != 0) {
            /* header write failed; fall through to cleanup */
        }
    }

    bam1_t *b = bam_init1();
    if (b) {
        int ret;
        long n = 0;
        /* Decode records from the fuzzed CRAM (this is the crash-frame path:
         * sam_read1 -> cram_get_bam_seq -> ... -> cram_decode_slice ->
         * hts_md5_update), then re-encode them via the CRAM writer. */
        while ((ret = sam_read1(in, hdr, b)) >= 0) {
            if (out) {
                if (sam_write1(out, hdr, b) < 0)
                    break;
            }
            if (++n > 100000)
                break; /* keep per-input work bounded */
        }
        bam_destroy1(b);
    }

    if (out) {
        hts_close(out); /* this also closes/owns omem and flushes */
        out = NULL;
        omem = NULL;
    } else if (omem) {
        if (hclose(omem) != 0) {
            /* ignore */
        }
        omem = NULL;
    }

    /* outbuf is owned by us (hopen wb mem gives us the buffer). */
    if (outbuf)
        free(outbuf);

    sam_hdr_destroy(hdr);
    hts_close(in);
    /* copy is owned by hts_hopen (took ownership); do not free it here. */
    return 0;
}