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
 * H6: cram_transcode_rg sibling route.
 *
 * Root cause: code in the CRAM region trusts header-embedded lengths
 * (itf8 / span) and advances pointers over a block without re-checking
 * cp < endp against the block's actual uncomp_size.  cram_transcode_rg
 * walks a compression-header block with safe_itf8_get and then does
 * `cp += i32;` repeatedly with no bound re-check.
 *
 * Route: rather than the pure-decode path that the other harnesses use
 * (sam_read1 -> cram_get_bam_seq -> cram_decode_slice), we open the
 * PoC-derived CRAM for READING and re-emit every record to a CRAM
 * OUTPUT file.  Writing CRAM from a CRAM source forces the transcode /
 * container-copy machinery (cram_encode_compression_header and the
 * compression-header block walk), a code path NOT exercised by the
 * decode-only harnesses.  The fuzzer owns the itf8 length prefixes in
 * the spliced compression-header block, so it can make the embedded
 * lengths exceed uncomp_size and drive cp past endp.
 */

static int initialised = 0;

static void ensure_init(void) {
    if (!initialised) {
        initialised = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 8)
        return 0;

    /* Build an in-memory CRAM from the fuzz bytes verbatim: keep the
     * PoC bytes-to-API mapping (hopen "mem:" + hts_hopen), so the
     * recorded PoC seeds this harness faithfully, then let mutations
     * vary the itf8 length prefixes inside the compression header. */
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
        hclose(memfile);
        return 0;
    }

    /* Only pursue sequence data (SAM/BAM/CRAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse (same as reference harness does). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * Open a CRAM output to /dev/null.  Writing CRAM while reading CRAM
     * drives the transcode / compression-header re-encode path, which
     * is where cram_transcode_rg and the unchecked itf8 block walk live.
     * This is a distinct route from the decode-only harnesses: it calls
     * sam_write1 into a CRAM writer, exercising the encoder side.
     */
    samFile *out = sam_open("/dev/null", "wc");
    if (!out) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* Writing the header into a CRAM output triggers the CRAM encoder
     * state setup that the copy/transcode paths rely upon. */
    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return 0;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /*
     * Drive records from the CRAM reader into the CRAM writer.  Each
     * record consumed forces the reader to decode slices (reaching
     * cram_decode_slice / the md5 region) AND the writer to assemble
     * containers and re-encode compression headers (reaching the
     * cram_transcode_rg-style block walk).  We keep a bound on the
     * iteration so a malformed-but-non-crashing input stays fast.
     */
    int n = 0;
    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);

    /* Close the writer first so the CRAM flush / container finalisation
     * (which walks compression headers) actually runs before teardown. */
    hts_close(out);
    hts_close(in);

    return 0;
}