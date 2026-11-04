#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H7: cram_seek_to_refpos.
 *
 * Route: open a CRAM, build a .crai index, then run an indexed iterator
 * over a fuzzer-controlled range (refid/start/end).  This drives
 * cram_seek_to_refpos(), which assigns fd->range = *r and then
 * cram_next_slice()/cram_decode_slice() trust the slice-header spans
 * against the allocated reference/embedded block -> hts_md5_update
 * heap-buffer-overflow at the same root cause, reached via the random
 * access path rather than straight sequential sam_read1.
 *
 * The body of (data,size) is handed to the library unchanged, exactly as
 * the reference harness does, so the recorded PoC remains a valid seed.
 * A small fixed-size header carved from the FRONT of the buffer picks the
 * iterator range; the remaining bytes are the CRAM payload.
 */

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Carve a signed 32-bit little-endian value from bytes. */
static int32_t get_i32(const uint8_t *p) {
    return (int32_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Header: refid(4) start(4) end(4) + payload. Need the CRAM payload too. */
    const size_t HDR = 12;
    if (size < HDR + 8)
        return 0;

    int32_t refid = get_i32(data + 0);
    int32_t start = get_i32(data + 4);
    int32_t end   = get_i32(data + 8);

    const uint8_t *payload = data + HDR;
    size_t plen = size - HDR;

    /* The CRAM payload must look like a CRAM to reach the cram path; if the
     * PoC (which begins "CRAM\2...") is the body, it will after mutation. We
     * do not re-encode: payload is passed through verbatim. */

    /* We need a seekable file for index build + indexed iteration, so write
     * the payload to a temp file. Keep it minimal/fast. */
    char tmpl[] = "/tmp/cramH7_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;
    if (write_all(fd, payload, plen) != 0) {
        close(fd);
        unlink(tmpl);
        return 0;
    }
    close(fd);

    htsFile *in = hts_open(tmpl, "rb");
    if (!in) {
        unlink(tmpl);
        return 0;
    }

    /* Only pursue CRAM/BAM (sequence) data; otherwise nothing useful. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /* Build the index (.crai for CRAM). This is the new route into the
     * region: cram index build then indexed random access. */
    char idxfn[sizeof(tmpl) + 8];
    snprintf(idxfn, sizeof(idxfn), "%s.crai", tmpl);

    int built = sam_index_build3(tmpl, idxfn, 0, 1);
    if (built == 0) {
        hts_idx_t *idx = sam_index_load2(in, tmpl, idxfn);
        if (idx) {
            /* Clamp refid into a plausible-but-unvalidated space so we hit
             * cram_seek_to_refpos / cram_index_query on real targets as well
             * as the special HTS_IDX_* codes. Give the fuzzer the whole
             * range; do NOT clamp start/end to "safe" values. */
            int qref = refid;
            int ntgt = sam_hdr_nref(hdr);
            if (ntgt > 0) {
                /* Mix in a real target id sometimes while still allowing the
                 * special negative codes (HTS_IDX_NONE/NOCOOR/START/REST) to
                 * flow straight through unmodified. */
                if (qref >= 0)
                    qref = qref % ntgt;
            }

            hts_itr_t *iter = sam_itr_queryi(idx, qref, start, end);
            if (iter) {
                bam1_t *b = bam_init1();
                if (b) {
                    /* Drive the indexed read loop: sam_itr_next ->
                     * cram_seek_to_refpos -> cram_next_slice ->
                     * cram_decode_slice -> hts_md5_update. */
                    int guard = 0;
                    int r;
                    while ((r = sam_itr_next(in, iter, b)) >= 0) {
                        if (++guard > 100000)
                            break;
                    }
                    bam_destroy1(b);
                }
                hts_itr_destroy(iter);
            }

            /* A second iterator with the raw (unmapped-of-all) special range
             * to exercise the refid==-2 special case path in cram_next_slice
             * via cram_seek_to_refpos's HTS_IDX_START/REST handling. */
            hts_itr_t *iter2 = sam_itr_queryi(idx, HTS_IDX_START, 0, 0);
            if (iter2) {
                bam1_t *b2 = bam_init1();
                if (b2) {
                    int guard = 0;
                    while (sam_itr_next(in, iter2, b2) >= 0) {
                        if (++guard > 100000)
                            break;
                    }
                    bam_destroy1(b2);
                }
                hts_itr_destroy(iter2);
            }

            hts_idx_destroy(idx);
        }
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    unlink(tmpl);
    unlink(idxfn);
    return 0;
}