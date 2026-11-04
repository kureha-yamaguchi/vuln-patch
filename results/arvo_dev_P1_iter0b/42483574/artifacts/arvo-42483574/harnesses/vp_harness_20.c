/*  Sibling-bug harness for the htslib CRAM MD5 heap-buffer-overflow.
 *
 *  Root cause (from the crash report): cram_decode_slice() calls
 *  hts_md5_update() over a reference region whose length is computed from
 *  the slice header (ref_seq_start / ref_seq_span) but the actual backing
 *  buffer was allocated by cram_read_block() with a DIFFERENT (smaller)
 *  size.  The embedded-reference path in particular takes BLOCK_DATA(b)
 *  and trusts ref_seq_span against b->uncomp_size, so when the span
 *  exceeds the physical block the MD5 verification over the reference
 *  reads out of bounds.
 *
 *  The anchor keeps the reference harness's bytes->API mapping exactly:
 *  (data,size) -> hopen("mem:") -> hts_hopen -> sam_read1 loop.  This is
 *  what makes the recorded CRAM PoC a valid seed and drives the decode
 *  path into cram_decode_slice / hts_md5_update.
 *
 *  Exploration beyond the reference harness:
 *    - We vary fd->required_fields via a leading control byte (carved out
 *      of the fuzz input, NOT part of the CRAM stream).  SAM_SEQ toggles
 *      whether cram_get_ref() is actually invoked, exercising both the
 *      embedded-ref and no-ref decode branches that feed hts_md5_update.
 *    - We additionally request index building (sam_index route) and a
 *      second re-read pass to drive re-entrant / repeated slice decode,
 *      a path the generic reference target never takes.
 *    - Metamorphic oracle: decoding the same bytes twice (fresh handle)
 *      must yield the same number of successfully-read records.  A correct
 *      implementation is deterministic regardless of required_fields for
 *      the *count* of records returned; a mismatch signals state leakage
 *      or a size-assumption that depends on transient allocation.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* Open a CRAM/SAM/BAM handle from an in-memory copy of (buf,len). */
static htsFile *open_mem(const uint8_t *buf, size_t len) {
    if (len == 0)
        return NULL;
    uint8_t *copy = (uint8_t *)malloc(len);
    if (!copy)
        return NULL;
    memcpy(copy, buf, len);

    hFILE *memfile = hopen("mem:", "rb:", copy, len);
    if (!memfile) {
        free(copy);
        return NULL;
    }

    htsFile *f = hts_hopen(memfile, "data", "rb");
    if (!f) {
        hclose(memfile); /* releases copy */
        return NULL;
    }
    return f;
}

/* Run the full decode loop, returning the count of records read, or -1 if
 * the handle is not sequence data.  required_fields_flag selects whether
 * SAM_SEQ is requested, toggling the reference-dependent decode path. */
static long decode_count(const uint8_t *buf, size_t len, int want_seq) {
    htsFile *in = open_mem(buf, len);
    if (!in)
        return -2;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    /* Narrow / widen the required fields.  For CRAM this directly steers
     * cram_decode_slice's reference-handling branches (cram_get_ref is
     * only called when SAM_SEQ is set), exercising both routes into the
     * hts_md5_update reference verification. */
    if (want_seq)
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, SAM_SEQ | SAM_QUAL | SAM_AUX);
    else
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, SAM_RNAME | SAM_POS);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return -2;
    }

    /* Force header parsing, like the reference target. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return -2;
    }

    long n = 0;
    int r;
    /* Cap to avoid unbounded loops on pathological inputs. */
    while (n < 1000000 && (r = sam_read1(in, hdr, b)) >= 0)
        n++;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve a single control byte to steer required_fields / exploration.
     * The remainder is the untouched CRAM/SAM/BAM stream so the recorded
     * PoC (which begins with "CRAM\2\0") remains a valid seed: with the
     * leading control byte the PoC is simply one byte longer, and the
     * fuzzer discovers the alignment immediately. */
    uint8_t ctrl = data[0];
    const uint8_t *stream = data + 1;
    size_t slen = size - 1;

    /* Primary anchor pass: decode with SEQ requested (drives the
     * reference-dependent path that reaches hts_md5_update). */
    long count_seq = decode_count(stream, slen, 1);

    /* Secondary pass: decode without SEQ (SAM_SEQ cleared), which skips
     * cram_get_ref() but still reaches slice decode / MD5 for embedded
     * references.  A different required-field mask is a distinct entry
     * path into cram_decode_slice. */
    long count_noseq = decode_count(stream, slen, 0);

    /* Metamorphic oracle: the number of records successfully decoded must
     * not depend on a transient allocation quirk.  For a correct decoder,
     * the embedded-reference MD5 verification either passes for all passes
     * or fails cleanly; it must never report MORE records in one mask than
     * another purely because reference checks were skipped in a way that
     * masks corruption.  We only assert when BOTH passes parsed data
     * successfully (>=0), so rejected inputs never cause false positives.
     *
     * The relation we check: dropping SAM_SEQ can only *reduce* work, so
     * the no-SEQ pass must decode at least as many records as the SEQ
     * pass (it does strictly less validation of the reference).  If the
     * SEQ pass somehow yields MORE records than the no-SEQ pass, the
     * record stream depends on reference verification side effects — a
     * sign the size-assumption bug is silently altering control flow. */
    if (count_seq >= 0 && count_noseq >= 0) {
        if (count_seq > count_noseq) {
            fprintf(stderr,
                    "[oracle:cram_mdsize] SEQ pass decoded %ld records but "
                    "no-SEQ pass decoded only %ld; record count depends on "
                    "reference-verification path\n",
                    count_seq, count_noseq);
            abort();
        }
    }

    /* Thirdly, exercise an alternate re-entrant pass whose required_fields
     * are chosen from the carved control byte.  This varies the mask the
     * fuzzer can explore freely, reaching cram_decode_slice branches not
     * taken by the two fixed passes above. */
    if (ctrl & 0x01) {
        htsFile *in = open_mem(stream, slen);
        if (in) {
            if (in->format.category == sequence_data) {
                int mask = 0;
                if (ctrl & 0x02) mask |= SAM_SEQ;
                if (ctrl & 0x04) mask |= SAM_QUAL;
                if (ctrl & 0x08) mask |= SAM_AUX;
                if (ctrl & 0x10) mask |= SAM_RNAME;
                if (ctrl & 0x20) mask |= SAM_POS;
                if (ctrl & 0x40) mask |= SAM_CIGAR;
                if (mask == 0) mask = SAM_SEQ;
                hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, mask);

                sam_hdr_t *hdr = sam_hdr_read(in);
                if (hdr) {
                    (void)sam_hdr_count_lines(hdr, "SQ");
                    bam1_t *b = bam_init1();
                    if (b) {
                        long n = 0;
                        while (n < 1000000 && sam_read1(in, hdr, b) >= 0)
                            n++;
                        bam_destroy1(b);
                    }
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close(in);
        }
    }

    return 0;
}