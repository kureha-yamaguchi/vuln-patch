#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/*
 * H2: read_2007_section_header route into dwg_decode_header_variables -> bit_read_B.
 *
 * Root cause under test: the R13-R2000 (and sibling R2007) header-variable
 * decoder runs per-bit readers (bit_read_B et al.) whose only guard lets
 * dat->byte == dat->size through, so a short/truncated AcDb:Header section
 * overreads one byte past the end of the buffer it runs on.
 *
 * Anchor: keep the reference harness's exact byte-to-API mapping -- pass
 * (data, size) straight into dwg_decode via a Bit_Chain with chain=data,
 * size=size. The recorded PoC (AC1015) replays through this unchanged and
 * reaches the R13-R2000 bit reader.
 *
 * Explore (new route): if the fuzzer mutates the magic to "AC1021" (R2007),
 * dwg_decode dispatches to decode_R2007 -> read_r2007_meta_data ->
 * read_2007_section_header, which calls the SAME dwg_decode_header_variables
 * on a decompressed/RS-decoded heap buffer. That is the H2 sibling site, a
 * route no accepted harness walks. We give libFuzzer the whole input range so
 * it can drive either dialect; we only constrain the shape enough to steer
 * AWAY from the unrelated pre-R13 double-free teardown bug (AC1001-AC1009).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* dwg_decode requires at least 58 bytes and an "AC" prefix. */
    if (size < 58)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /*
     * Steer away from the pre-R13 (R11, AC1001..AC1009) decode/free path:
     * that path has an unrelated library teardown double-free that is NOT the
     * root cause of this set. The version codes we want are the R13+ family:
     * AC1012 (R13), AC1014 (R14), AC1015 (R2000), AC1018 (R2004),
     * AC1021 (R2007), AC1024/AC1027 (R2010+). Reject anything whose detected
     * header version is pre-R13 before touching the decoder.
     */
    {
        char magic[8];
        Dwg_Version_Type ver;
        memset (magic, 0, sizeof (magic));
        memcpy (magic, data, 6);
        magic[6] = '\0';
        ver = dwg_version_hdr_type (magic);
        if (!ver)                 /* unknown magic -> nothing interesting */
            return 0;
        if (ver < R_13)           /* pre-R13 -> the unrelated double-free path */
            return 0;
    }

    /*
     * Build a working copy so that for R2007 inputs the fuzzer can also mutate
     * the magic in-place without us having to modify the const input. We splice
     * in the R2007 container scaffold ONLY when the carved steering byte asks
     * for it, otherwise we pass the bytes through verbatim (preserving the
     * exact PoC byte-to-API mapping for the R13-R2000 anchor).
     */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (!copy)
            return 0;
        memcpy (copy, data, size);

        /*
         * Carve a single steering byte from the tail of the input (not from the
         * magic/header region the decoder parses, so the PoC's mapping stays
         * intact). When bit 0 is set, force the R2007 dialect by rewriting the
         * version magic to "AC1021", pushing execution into decode_R2007 ->
         * read_2007_section_header -> dwg_decode_header_variables -- the H2
         * sibling route. Otherwise leave the magic alone.
         */
        unsigned char steer = copy[size - 1];
        if (steer & 0x01)
        {
            /* AC1021 = R2007. Keep byte 6 ('\0' region) as-is from the file. */
            copy[0] = 'A';
            copy[1] = 'C';
            copy[2] = '1';
            copy[3] = '0';
            copy[4] = '2';
            copy[5] = '1';
        }

        dat.chain = copy;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;

        memset (&dwg, 0, sizeof (dwg));

        /*
         * Re-check version after any splice: if we turned it into something the
         * library maps to pre-R13 (it won't for AC1021, but be safe), bail.
         */
        {
            char magic[8];
            Dwg_Version_Type ver;
            memset (magic, 0, sizeof (magic));
            memcpy (magic, copy, 6);
            magic[6] = '\0';
            ver = dwg_version_hdr_type (magic);
            if (!ver || ver < R_13)
            {
                free (copy);
                return 0;
            }
        }

        /*
         * Drive the real public decode API. For AC1021 this reaches the R2007
         * section-header decoder, which decompresses the AcDb:Header into a
         * heap buffer sized by the paged section header and then runs
         * dwg_decode_header_variables / bit_read_B against it -- the H2 site.
         * For other R13+ codes it exercises the respective dialect branches.
         */
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
            dwg_free (&dwg);
            free (copy);
            return 0;
        }

        dwg_free (&dwg);
        free (copy);
    }

    return 0;
}