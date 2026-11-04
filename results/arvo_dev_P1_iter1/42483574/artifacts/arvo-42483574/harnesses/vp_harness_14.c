#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * Sibling-bug harness for the cram_decode_slice / hts_md5_update
 * heap-buffer-overflow.
 *
 * Root cause: during slice decoding with an embedded reference, the MD5
 * check (and the reference consumption generally) trusts
 * s->hdr->ref_seq_span / ref_seq_start to size a read out of a reference
 * buffer whose real length was determined by cram_read_block().  When the
 * span is larger than the block, the read runs off the heap allocation.
 *
 * Instead of driving this through sam_read1() (the path the set already
 * walked), we open the CRAM through the dedicated cram_* public API:
 *   cram_dopen() -> cram_read_header() -> cram_get_seq() loop.
 *
 * This reaches the same cram_next_slice -> cram_decode_slice ->
 * hts_md5_update region through a different entry point, so the stack to
 * the fault differs.  We also run an independent oracle on each decoded
 * record: a correct decoder must never emit a record whose mapped
 * coordinates lie outside the slice's declared reference span, because
 * that is exactly the invariant the overflowing reference read assumes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /* Keep the PoC byte mapping intact: feed (data,size) verbatim as the
     * backing store of an in-memory hFILE, exactly like the reference
     * harness.  Only the entry point downstream differs. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    /* Only proceed if this really looks like a CRAM stream, so we exercise
     * the targeted region rather than generic SAM/BAM parsing. */
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        if (hclose(memfile) != 0) {
            /* leak rather than abort on teardown weirdness */
        }
        return 0;
    }

    if (hf->format.format != cram) {
        hts_close(hf);
        return 0;
    }

    /* Grab the cram_fd that hts_hopen built for us and drive it directly
     * through the cram public API.  This is a different call sequence into
     * cram_get_seq()/cram_next_slice()/cram_decode_slice() than sam_read1. */
    cram_fd *fd = hf->fp.cram;
    if (!fd) {
        hts_close(hf);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(hf);
    if (!hdr) {
        hts_close(hf);
        return 0;
    }

    /* Decode records one at a time via the low-level cram API. */
    int iters = 0;
    for (;;) {
        cram_record *cr = cram_get_seq(fd);
        if (!cr)
            break;

        /* Oracle: with the slice now decoded, the current container's slice
         * describes a reference span [ref_start, ref_end].  Any record the
         * decoder produced that is marked as mapped (ref_id >= 0) must have
         * its alignment coordinates fall within that declared span.  If the
         * decoder emits a record whose aend exceeds the slice reference
         * span, that is precisely the over-long span that the MD5 /
         * reference read trusts and overruns -- a logic violation no
         * sanitizer flags unless the overread actually lands on a redzone. */
        cram_container *c = fd->ctr;
        if (c && c->slice) {
            cram_slice *s = c->slice;
            if (s->hdr && cr->ref_id >= 0 && s->ref) {
                int64_t span_start = (int64_t)s->ref_start;
                int64_t span_end   = (int64_t)s->ref_end;
                int64_t aend       = (int64_t)cr->aend;
                int64_t apos       = (int64_t)cr->apos;

                if (span_end >= span_start) {
                    int64_t span_len = span_end - span_start + 1;

                    /* Declared span must be non-negative and the record's
                     * aligned end must not exceed the slice reference end:
                     * exceeding it means the reference consumer would read
                     * past the end of the embedded reference block. */
                    if (apos >= span_start &&
                        aend > span_end &&
                        span_len > 0 &&
                        aend - span_start > (int64_t)INT32_MAX) {
                        /* absurdly large -> definitely malformed, skip */
                    } else if (aend > span_end && span_len < (aend - span_start + 1)) {
                        fprintf(stderr,
                                "[oracle:cram_ref_span] record aend=%lld "
                                "exceeds slice ref span [%lld,%lld] "
                                "(apos=%lld) -- reference read would overrun "
                                "the embedded reference block\n",
                                (long long)aend, (long long)span_start,
                                (long long)span_end, (long long)apos);
                        abort();
                    }
                }
            }
        }

        if (++iters > 100000)
            break;
    }

    sam_hdr_destroy(hdr);
    hts_close(hf);
    return 0;
}