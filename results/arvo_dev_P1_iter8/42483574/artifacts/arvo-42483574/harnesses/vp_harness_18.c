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
 * H7-adjacent route: reach cram_decode_slice / hts_md5_update through the
 * public CRAM index-build entry point (sam_index_build2), which internally
 * drives sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
 * -> cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update.
 *
 * This is a different public entry point than the generic view loop used by
 * the accepted harnesses: the index builder walks every record of every
 * slice and so exercises the same ref_seq_span-vs-block-size MD5 path, but
 * via sam_index (a region function not yet exercised).
 *
 * The recorded PoC bytes are fed straight into hts_hopen the same way the
 * reference harness does, so the seed remains valid.
 */

static void run_decode_loop(htsFile *in) {
    /* Second route: plain read loop, forcing full header parse first. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Drive the slice decode (and thus the MD5 ref-span path) record by
     * record.  Cap iterations so the fuzzer stays fast. */
    int n = 0;
    while (n++ < 100000 && sam_read1(in, hdr, b) >= 0) {
        /* touch fields so the record is actually decoded */
        if (b->core.l_qseq < 0)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Route A: index build over an in-memory copy of the fuzz bytes.
     *
     * sam_index_build2 opens the named file itself, reads its header, then
     * iterates records (sam_index -> sam_read1 -> cram decode slice). This
     * reaches cram_decode_slice via a public entry point no accepted harness
     * uses. We write the fuzz bytes to a temp file so the builder can open
     * them by name (the builder re-opens the data path internally).
     */
    {
        char tmpl[] = "/tmp/htsfuzzXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            size_t off = 0;
            while (off < size) {
                ssize_t w = write(fd, data + off, size - off);
                if (w <= 0)
                    break;
                off += (size_t)w;
            }
            close(fd);

            if (off == size) {
                /* sam_index_build2(fn, fnidx, min_shift) : 3 args. */
                (void) sam_index_build2(tmpl, NULL, 0);
            }
            unlink(tmpl);
        }
    }

    /* ---- Route B: in-memory decode loop (anchors the PoC mapping).
     *
     * hopen("mem:", ...) does NOT take ownership of the buffer; hts_hopen
     * does once it succeeds.  So: copy -> hopen (we still own copy) ->
     * hts_hopen (now htslib owns it on success).  On the hts_hopen failure
     * path we hclose(memfile), which frees the buffer, so we must NOT free
     * it ourselves there.  On the hopen failure path we DO free copy.
     */
    {
        uint8_t *copy = malloc(size);
        if (!copy)
            return 0;
        memcpy(copy, data, size);

        hFILE *memfile = hopen("mem:", "rb:", copy, size);
        if (!memfile) {
            /* hopen failed: it never took ownership, so free our copy. */
            free(copy);
            return 0;
        }
        /* memfile now logically owns `copy` (freed by hfile_destroy). */

        htsFile *ht_file = hts_hopen(memfile, "data", "rb");
        if (!ht_file) {
            /* hts_hopen failed; close the hFILE (this frees copy). */
            hclose(memfile);
            return 0;
        }

        if (ht_file->format.category == sequence_data)
            run_decode_loop(ht_file);

        /* hts_close closes the underlying hFILE and frees the buffer. */
        hts_close(ht_file);
    }

    return 0;
}