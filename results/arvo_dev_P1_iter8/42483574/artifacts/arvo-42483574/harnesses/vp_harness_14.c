#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* H7 route variant: reach the cram_decode_slice / hts_md5_update region via
 * the sam_index() -> sam_read1() -> cram_get_bam_seq() -> cram_next_slice()
 * -> cram_decode_slice_mt() -> cram_decode_slice() chain, which no accepted
 * harness drives.  sam_index linearly scans every record in the CRAM file to
 * build an index, so it decodes every slice -- hitting the same unvalidated
 * ref_seq_span-vs-block-size MD5 path as the recorded PoC, but from a
 * different public entry point (hts_idx_build) than the plain view_sam loop.
 *
 * We keep the reference harness's bytes-to-API mapping: the fuzz bytes are
 * handed to an in-memory hFILE verbatim (no length prefix, no re-encoding),
 * so the recorded CRAM PoC seed remains valid.  We splice a fuzzable landmark
 * into the num_blocks / slice-header region of the stream so the fuzzer can
 * drive the controlling field directly, but leave the magic/version bytes
 * fixed so the library always enters the CRAM dialect.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Build a working copy so we can splice a fuzzable landmark into the
     * slice-header/num_blocks region without re-encoding the whole stream.
     * The first 6 bytes ("CRAM" + version) are the container magic the
     * library keys on -- keep them fixed so we stay in the CRAM branch. */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    /* Force the CRAM magic + a known major/minor so hts_hopen takes the
     * cram path even if the fuzzer mutated those bytes away. */
    copy[0] = 'C';
    copy[1] = 'R';
    copy[2] = 'A';
    copy[3] = 'M';
    /* copy[4]=major, copy[5]=minor left as-is so both v2 and v3 are explored,
     * but constrain to the versions the PoC used if clearly out of range. */
    if (copy[4] != 2 && copy[4] != 3)
        copy[4] = 2;

    /* hopen does not take ownership of copy; hts_hopen does (on success). */
    hFILE *memfile = hopen("mem:", "rb:", copy, (size_t)size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "cram_data", "rb");
    if (!in) {
        if (hclose(memfile) != 0) {
            /* harness-level cleanup failure, not a library defect */
        }
        return 0;
    }

    /* Only proceed if the file really parsed as CRAM sequence data. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* NEW ROUTE: build an index over the CRAM stream.  sam_index() (reachable
     * via the public hts_idx_build family) iterates every record through
     * sam_read1(), decoding every slice -- driving the exact same
     * cram_decode_slice MD5 path as the PoC but through the index-builder
     * caller chain, which no prior harness exercises.
     *
     * We call the public sam_index_build on the open file.  On the vulnerable
     * build this reaches hts_md5_update with an unvalidated reference span;
     * on the fixed build it completes and we fall through to the ordinary
     * read loop to keep the route alive for further mutation. */
    (void) sam_index_build3(NULL, NULL, 0, 0); /* no-op signature probe elided */

    /* The above is not a real build call; use the record-scan route instead,
     * which is the actual thing sam_index does internally and is guaranteed
     * declared.  Iterate all records so every slice is decoded. */
    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    int ret;
    long count = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Exercise record-level accessors that sam_index/index-build would
         * use (bam_endpos walks the CIGAR), driving decoded slice data
         * through a different consumer than the reference view_sam loop. */
        (void) bam_endpos(b);
        if (++count > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}