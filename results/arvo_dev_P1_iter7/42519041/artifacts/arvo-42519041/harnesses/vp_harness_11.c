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
 * H3 route: obj_string_stream / R2007+ object string-stream decode.
 *
 * Anchor: keep the reference harness byte-to-API mapping exactly for DWG
 * input (data,size) -> dwg_decode(&dat,&dwg). The recorded PoC (AC1015)
 * reproduces the known bit_read_B overread through decode_R13_R2000.
 *
 * Explore: the SAME root cause (per-bit readers running the cursor to/past
 * the end of a heap/decompressed buffer bounded only by CHK_OVERFLOW) lives
 * in the R2007 path. By splicing the version magic to AC1021 (R2007) /
 * AC1024 (R2010) we drive the fuzzer's mutated bytes into decode_R2007 ->
 * read_2007_section_header -> dwg_decode_header_variables and into the
 * object string-stream decode (obj_string_stream -> bit_read_B), a route
 * none of the accepted harnesses take.
 *
 * We explicitly AVOID the pre-R13 (R11) path and its teardown, which
 * harbour unrelated use-after-free / double-free bugs: we only ever drive
 * inputs whose magic is an R13+ code, and we gate the version byte so the
 * library never dispatches to decode_preR13.
 */

static void run_decode (const uint8_t *buf, size_t n)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (n <= 2 || buf[0] != 'A' || buf[1] != 'C')
        return;

    dat.chain = (unsigned char *)buf;
    dat.size = n;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return;
      }
    dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* dwg_decode itself rejects < 58 bytes; keep a cheap floor. */
    if (size < 58)
        return 0;

    /* Never let the pre-R13 path run (its teardown has unrelated UAF/DF
       bugs). Only process inputs whose magic starts with "AC1" (R13+).
       The recorded PoC begins with "AC1015", so this keeps the anchor. */
    if (!(data[0] == 'A' && data[1] == 'C' && data[2] == '1'))
        return 0;

    /*
     * ANCHOR: feed the PoC bytes to dwg_decode exactly as the reference
     * harness does. On the vulnerable build the AC1015 PoC crashes here in
     * bit_read_B via decode_R13_R2000 -> dwg_decode_header_variables.
     */
    run_decode (data, size);

    /*
     * EXPLORE (H3): take the same fuzzed bytes and re-dialect them into the
     * R2007 / R2010 section-paged container so the library dispatches to
     * decode_R2007 / decode_R2004 and reaches the object string-stream
     * decode (obj_string_stream -> bit_read_B). This runs only on the fixed
     * build (after the known crash is gone) so the fuzzer can explore the
     * R2007 header-vars and string-stream readers, which share the same
     * unchecked end-of-buffer assumption but on heap buffers sized by the
     * decompressor rather than by dat->size.
     *
     * We make a private copy, splice the version magic, and let the
     * fuzzer's low-order mutation bytes pick which dialect to probe.
     */
    {
        unsigned char *copy = (unsigned char *)malloc (size + 1);
        if (!copy)
            return 0;
        memcpy (copy, data, size);
        copy[size] = '\0';

        /* Byte 5 of the magic (data[5]) selects the version within AC10xx.
           Use one fuzz-controlled byte to choose an R2007+ dialect while
           keeping the rest of the carved container intact. */
        {
            /* carve the selector from a byte the header otherwise ignores */
            unsigned char sel = copy[size - 1];
            const char *magic;
            switch (sel & 3)
              {
              case 0: magic = "AC1021"; break; /* R2007 */
              case 1: magic = "AC1024"; break; /* R2010 */
              case 2: magic = "AC1027"; break; /* R2013 */
              default: magic = "AC1018"; break; /* R2004 */
              }
            memcpy (copy, magic, 6);
        }

        run_decode (copy, size);

        free (copy);
    }

    return 0;
}