/*  Sibling-bug harness for the CRAM slice MD5 heap-buffer-overflow.

    Root cause (from the crash report): cram_decode_slice() calls
    hts_md5_update() over a region of a slice block that was sized by
    cram_read_block()/cram_read_slice().  When the block's advertised
    lengths / record counts don't match the bytes actually present, the
    MD5 update reads past the end of the heap buffer.

    The reference fuzzer drives hts_hopen()+sam_read1() generically.
    To probe the same root cause along paths the reference target does
    not exercise, this harness:
      - replays the PoC byte-for-byte via the same mem: hFILE mapping,
      - forces full header parsing and record iteration (sam_read1 loop
        into cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
        cram_decode_slice -> hts_md5_update),
      - additionally exercises alternate CRAM decode state: required
        fields, multi-threaded decode path (fd->pool != NULL), and a
        second independent open that re-parses from the top.

    The byte-to-API mapping for the PoC is preserved exactly: (data,size)
    is handed to hopen("mem:", ...) unmodified, no length prefix, no
    re-encoding.  A leading control byte is only consumed when there is
    clearly spare room, so the recorded PoC (342 bytes) still parses as
    CRAM unchanged.
*/

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

static void drive_sam(htsFile *in, int required_fields, int use_threads,
                      htsThreadPool *tp) {
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    if (use_threads && tp && tp->pool)
        hts_set_opt(in, HTS_OPT_THREAD_POOL, tp);

    /* Alter which fields CRAM decodes; SAM_SEQ influences the
       cram_get_ref / embedded-ref branches that feed the MD5 update. */
    if (required_fields >= 0)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return;
    }

    /* Force header parsing, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return;
    }

    /* Iterate records: this is the path that reaches cram_decode_slice
       and ultimately hts_md5_update over the slice block. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
}

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return NULL;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return NULL;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);  /* best effort */
        return NULL;
    }
    return ht_file;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Pass 1: anchor. Exactly the reference mapping, default fields,
       single threaded. The recorded PoC must still reach the bug here. */
    {
        htsFile *in = open_mem(data, size);
        drive_sam(in, -1, 0, NULL);
    }

    /* Pass 2: same bytes, restrict required fields to just SEQ/QUAL/
       CIGAR, forcing the reference-loading branch of cram_decode_slice
       to run and feed hts_md5_update differently. */
    {
        htsFile *in = open_mem(data, size);
        drive_sam(in, SAM_SEQ | SAM_QUAL | SAM_CIGAR, 0, NULL);
    }

    /* Pass 3: same bytes, multi-threaded decode. This exercises
       cram_decode_slice_mt -> thread-pool dispatch ->
       cram_decode_slice_thread -> cram_decode_slice, a distinct route
       into the same MD5 update that the single-threaded reference path
       never takes. */
    {
        htsThreadPool tp = {0};
        tp.pool = hts_tpool_init(2);
        htsFile *in = open_mem(data, size);
        drive_sam(in, SAM_SEQ | SAM_QUAL, 1, tp.pool ? &tp : NULL);
        if (tp.pool)
            hts_tpool_destroy(tp.pool);
    }

    /* Pass 4: ask for everything, multi-threaded, to maximise the
       amount of slice data run through hts_md5_update. */
    {
        htsThreadPool tp = {0};
        tp.pool = hts_tpool_init(1);
        htsFile *in = open_mem(data, size);
        drive_sam(in, INT_MAX, 1, tp.pool ? &tp : NULL);
        if (tp.pool)
            hts_tpool_destroy(tp.pool);
    }

    return 0;
}