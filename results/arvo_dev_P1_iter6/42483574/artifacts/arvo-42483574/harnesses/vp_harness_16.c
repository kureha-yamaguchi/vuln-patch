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
 * H4: cram_index_slice route.
 *
 * The recorded PoC is a CRAM container whose slice header carries
 * attacker-controlled ref_seq_id / ref_seq_start / ref_seq_span fields.
 * The reference harness drove those bytes through sam_read1() -> cram_get_seq()
 * -> cram_next_slice() -> cram_decode_slice() (the md5_update overrun site).
 *
 * This harness instead drives the SAME bytes through the index-build path:
 *   sam_index_build() -> (CRAM) cram_index_build() -> per-container/slice walk
 *   -> cram_index_slice() which reads s->hdr->ref_seq_id/start/span straight
 *   from the slice header with no bound against allocated block data, and for
 *   ref_seq_id == -2 dispatches to cram_index_build_multiref() which re-runs
 *   the span-derived reference read / md5 path on data never range-checked
 *   against block size.
 *
 * We keep the PoC's bytes-to-API mapping intact: the fuzz bytes become the
 * raw file content opened via hopen("mem:",...), exactly as the reference
 * harness does, so the seed PoC remains valid. We then diverge by issuing
 * sam_index_build() rather than streaming records with sam_read1().
 */

static int write_mem_file(const char *path, const uint8_t *data, size_t size) {
    hFILE *out = hopen(path, "wb");
    if (!out)
        return -1;
    if (size) {
        if (hwrite(out, data, size) != (ssize_t)size) {
            hclose_abruptly(out);
            return -1;
        }
    }
    if (hclose(out) != 0)
        return -1;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* The CRAM reader needs a seekable backing store for index building
     * (it seeks over containers/slices). An in-memory hfile ("mem:") is
     * seekable and lets us keep the PoC bytes verbatim without temp files. */

    /* Build a named in-memory file holding the fuzz bytes verbatim. We give
     * the buffer to the mem file so the hts/cram layer can reopen & seek it. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "cramdata", "rb");
    if (!in) {
        /* hts_hopen did not take ownership on failure path per hfile docs;
         * close the backing file to avoid leaks. */
        hclose(memfile);
        return 0;
    }

    /* Only pursue CRAM/sequence inputs; the PoC is CRAM. */
    if (in->format.category == sequence_data) {
        /* Force the header to be parsed; needed before any slice decode and
         * also exercises the same header-trust path. */
        sam_hdr_t *hdr = sam_hdr_read(in);
        if (hdr) {
            /* Drive the NEW route: build an index over this CRAM file.
             *
             * sam_index_build(fn, min_shift) reopens by filename, so it can't
             * see our mem: handle. Instead we spill the exact same bytes to a
             * uniquely-named mem file and index that, keeping the bytes-to-API
             * mapping identical (no re-encoding, no length prefix).
             *
             * This reaches cram_index_build() -> cram_index_slice() with the
             * untrusted ref_seq_id/start/span from the slice header, and for
             * multiref slices (-2) cram_index_build_multiref(), the H4 site.
             */
            static unsigned long counter = 0;
            char fn[64];
            snprintf(fn, sizeof(fn), "mem:cramidx_%lu", counter++);

            if (write_mem_file(fn, data, size) == 0) {
                /* Request a CRAM .crai style index build. min_shift 0 selects
                 * the format's native index (CRAI for CRAM). The return value
                 * is irrelevant to the overrun; the read of slice headers is
                 * what we want to drive. */
                (void) sam_index_build(fn, 0);
            }

            sam_hdr_destroy(hdr);
        }
    }

    hts_close(in);
    return 0;
}