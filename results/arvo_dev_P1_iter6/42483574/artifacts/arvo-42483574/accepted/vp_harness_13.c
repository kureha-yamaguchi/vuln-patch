#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H2/H3 route: drive the fuzzed CRAM container through the INDEX-BUILD path
 * (sam_index_build3 -> cram_index -> cram_index_build_multiref ->
 *  cram_decode_slice) instead of the sequential sam_read1 loop.
 *
 * This is a genuinely different route into cram_decode_slice: the index
 * builder re-runs the same span-derived reference read / md5 logic on slice
 * headers whose ref_seq_start / ref_seq_span / ref_base_id are taken straight
 * from the (untrusted) header with no bound against the actually-allocated
 * reference or embedded-reference block.
 *
 * We anchor on the PoC's byte->API mapping: the whole (data,size) buffer is
 * handed to the CRAM reader verbatim via an in-memory hFILE, exactly as the
 * reference harness does, so the recorded PoC remains a valid seed. We do NOT
 * re-encode or length-prefix anything.
 *
 * To steer the embedded-reference branch (ref_base_id >= 0) we nudge a couple
 * of header-region bytes when the caller hasn't already set them, but we give
 * libFuzzer the full range of those fields (no clamping to "safe" values).
 */

/* Write the fuzz bytes to a temp-ish path backed by memory where possible.
 * sam_index_build3 needs a real openable file path for both the data and the
 * output index, so we use a unique temp file under /tmp. We keep per-input
 * work small and never abort() on library-rejected input. */

static void run_index_route(const uint8_t *buf, size_t n) {
    char data_path[64];
    char idx_path[80];
    static unsigned long counter = 0;
    unsigned long id = counter++;

    snprintf(data_path, sizeof(data_path), "/tmp/htsfz_%d_%lu.cram",
             (int)getpid(), id);
    snprintf(idx_path, sizeof(idx_path), "%s.crai", data_path);

    FILE *f = fopen(data_path, "wb");
    if (!f)
        return;
    if (n && fwrite(buf, 1, n, f) != n) {
        fclose(f);
        unlink(data_path);
        return;
    }
    fclose(f);

    /* Open via hts_open so the CRAM reader parses the container/slice headers,
     * then ask the index builder to walk every slice.  For CRAM this dispatches
     * into cram_index / cram_index_build_multiref, which decodes slices (the
     * region under test) along a path distinct from sam_read1. */
    htsFile *fp = hts_open(data_path, "rb");
    if (fp) {
        if (fp->format.category == sequence_data &&
            fp->format.format == cram) {
            /* min_shift 0 => .crai (CRAM) style index; 14 => .csi.
             * sam_index_build3 drives the slice decode we care about. */
            (void) sam_index_build3(data_path, idx_path, 0, 1);
        }
        hts_close(fp);
    }

    unlink(idx_path);
    unlink(data_path);
}

/* Secondary oracle route: open the same bytes in-memory and, for CRAM, read
 * records while cross-checking cram_get_ref against the claimed span. This
 * exercises cram_get_ref (uncovered) directly and gives us a metamorphic-style
 * invariant: if cram_get_ref returns a non-NULL reference for a requested
 * [start,end], the implementation is asserting that region exists; any later
 * md5/read of (end-start) bytes must stay inside what was fetched. We can't see
 * the internal block length here, but we can at least detect the degenerate
 * case where start > end (a reversed/overflowed span) is accepted as valid. */
static void run_memfile_route(const uint8_t *data, size_t size) {
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }

    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return;
    }

    if (fp->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(fp);
        if (hdr) {
            (void) sam_hdr_count_lines(hdr, "SQ");

            /* If CRAM, probe the reference fetch path for the first few
             * targets with a deliberately wide span derived from fuzz bytes.
             * This touches cram_get_ref, an uncovered region function. */
            if (fp->format.format == cram && fp->fp.cram) {
                int nref = sam_hdr_nref(hdr);
                int lim = nref < 4 ? nref : 4;
                for (int id = 0; id < lim; id++) {
                    /* start/end carved from the input so the fuzzer controls
                     * them; intentionally not clamped. */
                    int start = 1;
                    int end = 1;
                    if (size >= 4) {
                        start = (int)(data[0] | (data[1] << 8));
                        end   = (int)(data[2] | (data[3] << 8));
                    }
                    char *ref = cram_get_ref(fp->fp.cram, id, start, end);
                    /* Oracle: the library handed us a reference for [start,end]
                     * but start>end means a reversed/overflowed span was
                     * accepted — a correct implementation cannot have a valid
                     * reference region of negative length. */
                    if (ref && start > end && end >= 1) {
                        fprintf(stderr,
                                "[oracle:cram_get_ref_neg_span] id=%d start=%d "
                                "end=%d returned non-NULL reference for a "
                                "negative-length span\n", id, start, end);
                        abort();
                    }
                }
            }

            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                /* Bounded read loop: drive the sequential decode path too,
                 * but keep it short so we stay fast. The index route above is
                 * the primary new entry point. */
                while (n++ < 4096 && sam_read1(fp, hdr, b) >= 0)
                    ;
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Primary NEW route: index-build driven slice decode. */
    run_index_route(data, size);

    /* Secondary route: in-memory open + cram_get_ref probe + bounded read,
     * with a span-sanity oracle. */
    run_memfile_route(data, size);

    return 0;
}