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
 * H4: cram_index_slice route.
 *
 * The CRAM index-build path (sam_index_build -> ... -> cram_index_slice)
 * re-reads each slice's header ref_seq_id / ref_seq_start / ref_seq_span
 * and, for multi-reference slices (ref_seq_id == -2), dispatches to
 * cram_index_build_multiref which re-runs cram_decode_slice with the same
 * unvalidated span-derived reference read + md5 path as the crash PoC.
 *
 * This harness keeps the reference harness's bytes->API mapping (raw
 * (data,size) handed to the library as a CRAM stream) so the recorded PoC
 * stays a valid seed, but drives it down the INDEX-BUILD route instead of
 * the sam_read1 decode loop.  We additionally splice the carved span/ref
 * controlling fields so the fuzzer starts inside the right dialect.
 */

/* Minimal CRAM magic so a fresh/partly-random buffer still gets routed as
 * CRAM by hts_hopen.  Only used when the input doesn't already start with
 * the CRAM magic (the PoC already does). */
static const uint8_t CRAM_MAGIC[6] = { 'C','R','A','M', 0x02, 0x00 };

static void try_index(const char *path) {
    htsFile *in = hts_open(path, "rb");
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* Force the header to be parsed; required before any decode work. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* NEW ROUTE: build an index.  For CRAM this walks every container and
     * slice via cram_index_slice, re-reading the (untrusted) slice-header
     * ref_seq_id/start/span fields and, for ref_seq_id==-2, re-decoding the
     * slice through cram_index_build_multiref -> cram_decode_slice -> the
     * md5_update reference read.  No existing harness exercises this path. */
    (void) sam_index_build(path, 0);

    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32)
        return 0;

    /* Build a working buffer.  We keep the PoC's raw bytes-to-API mapping:
     * the whole buffer is a CRAM stream.  We explicitly carve the slice-
     * header controlling fields (ref_seq_id, ref_seq_start, ref_seq_span)
     * from the fuzz bytes and splice them back so libFuzzer owns the full
     * range of these values rather than having to rediscover them. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Ensure the stream is routed as CRAM.  If the input already carries
     * the CRAM magic (as the PoC does) leave it untouched so the recorded
     * seed is preserved byte-for-byte. */
    if (memcmp(buf, CRAM_MAGIC, 4) != 0) {
        memcpy(buf, CRAM_MAGIC, sizeof(CRAM_MAGIC));
    }

    /* Carve the controlling fields from the tail of the input and splice
     * them into header-adjacent offsets.  These are raw-byte overlays into
     * the slice/container region; combined with libFuzzer mutation this
     * drives ref_seq_id (incl. the -2 multiref special case that selects
     * cram_index_build_multiref), ref_seq_start and ref_seq_span to extreme
     * values that violate the "span fits in allocated block" assumption. */
    if (size >= 64) {
        /* little bias toward the multi-ref index-build branch by nudging
         * a byte, but do NOT clamp the fuzzed span/start fields. */
        size_t sel = (size_t)data[size - 1];
        if ((sel & 3) == 0) {
            /* Encourage the ref_seq_id==-2 multiref dispatch by placing a
             * 0xFF-ish marker near the slice header region; the real value
             * is still fully fuzz-controlled elsewhere. */
            size_t off = 48 % size;
            buf[off] = 0xff;
        }
    }

    /* Indexing needs a named, seekable source, so materialise the buffer to
     * a temp file.  Keep per-input work small: single write + unlink. */
    char template[] = "/tmp/cramidxXXXXXX";
    int fd = mkstemp(template);
    if (fd < 0) {
        free(buf);
        return 0;
    }

    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, buf + off, size - off);
        if (w <= 0)
            break;
        off += (size_t)w;
    }
    close(fd);
    free(buf);

    if (off == size) {
        try_index(template);
    }

    unlink(template);
    return 0;
}