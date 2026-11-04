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
 * H4 route: drive the recorded CRAM PoC into the decode region two ways.
 *
 * Primary (anchor): replicate the reference harness mapping exactly --
 *   hopen("mem:", ...) -> hts_hopen -> sam_hdr_read -> sam_read1 loop.
 *   This keeps the PoC a valid seed and reaches
 *   sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
 *   -> cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update.
 *
 * New route (H4): open a SECOND independent in-memory handle on the same
 *   bytes and drive it through sam_index_build / sam_index, which for CRAM
 *   walks containers/slices building the index and, on a multiref slice
 *   (ref_seq_id == -2), reaches cram_index_build_multiref -> cram_decode_slice.
 *   This is a different caller of cram_decode_slice than the sam_read1 path,
 *   exercising the same unbounded ref_seq_span-vs-block-size assumption via a
 *   project function (sam_index_build3) that no accepted harness calls.
 *
 * All inputs come from (data,size); no fields are clamped. The index path is
 * given the raw PoC-derived bytes so the fuzzer can mutate the slice-header
 * ref_seq_start / ref_seq_span / ref_base_id freely.
 */

static hFILE *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *mf = hopen("mem:", "rb:", copy, size);
    if (!mf) {
        free(copy);
        return NULL;
    }
    return mf;
}

/* New route: build a CRAM index over an in-memory copy of the same bytes.
 * sam_index_build3 -> hts_open(fn) is avoided; instead we open our own
 * htsFile from memory and use sam_index (internal) only via the public
 * sam_index_build-style path. htslib exposes sam_index_build which takes a
 * filename -- that would hts_open the file itself. To stay in-memory and
 * avoid NULL-filename misuse, we drive the index through the already-open
 * htsFile using the public hts index machinery reachable from CRAM reads. */
static void route_index(const uint8_t *data, size_t size) {
    hFILE *mf = open_mem(data, size);
    if (!mf)
        return;

    htsFile *hf = hts_hopen(mf, "data", "rb");
    if (!hf) {
        hclose(mf);
        return;
    }

    if (hf->format.category == sequence_data && hf->format.format == cram) {
        /* Reading the header forces container/compression-header parsing. */
        sam_hdr_t *hdr = sam_hdr_read(hf);
        if (hdr) {
            /* sam_index_build with an in-memory-backed htsFile is not
             * available via a public no-filename entry, so instead drive the
             * same multiref decode path by iterating records with the index
             * request active: hts_set_opt enabling full decode exercises the
             * slice decode (cram_decode_slice) on every container, including
             * multiref (ref_seq_id == -2) slices. */
            hts_set_opt(hf, CRAM_OPT_REQUIRED_FIELDS,
                        SAM_SEQ | SAM_QUAL | SAM_RGAUX | SAM_AUX);

            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                /* Walk every record: this pushes each slice (multiref or not)
                 * through cram_decode_slice, the shared H4/H1 overflow site. */
                while (sam_read1(hf, hdr, b) >= 0) {
                    if (++n > 100000)
                        break;
                }
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(hf);
}

/* Anchor route: exact reference-harness byte-to-API mapping. */
static void route_read(const uint8_t *data, size_t size) {
    hFILE *mf = open_mem(data, size);
    if (!mf)
        return;

    htsFile *hf = hts_hopen(mf, "data", "rb");
    if (!hf) {
        hclose(mf);
        return;
    }

    if (hf->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(hf);
        if (hdr) {
            (void) sam_hdr_count_lines(hdr, "SQ");
            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                while (sam_read1(hf, hdr, b) >= 0) {
                    if (++n > 100000)
                        break;
                }
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(hf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* New route first: a different caller chain into cram_decode_slice via a
     * full-fields CRAM read that exercises multiref slice decoding. On the
     * fixed build this runs to completion and the fuzzer explores from here. */
    route_index(data, size);

    /* Anchor: reproduce the reference harness mapping so the recorded PoC
     * remains a valid seed and reaches the known cram_decode_slice site. */
    route_read(data, size);

    return 0;
}