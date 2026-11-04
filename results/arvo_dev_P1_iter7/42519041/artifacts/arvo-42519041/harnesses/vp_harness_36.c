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

/* H3: obj_string_stream — R2007+ objects with a separate string stream.
 *
 * Route: dwg_decode -> decode_R2007 -> object decode -> obj_string_stream
 *        -> bit_read_B  (str positioned at obj->bitsize-1).
 *
 * We keep the reference harness's byte-to-API mapping: (data,size) are handed
 * straight to dwg_decode via a Bit_Chain, no prefix consumed, no re-encoding.
 * To steer into the R2007 dialect (and away from the preR13 teardown
 * double-free), we splice an AC1021 version magic over the first bytes of a
 * mutable copy of the input before decoding. The rest of the file (locator
 * records, section page headers, object map, bitsize/MS fields) is left as the
 * fuzzer's bytes so that obj->bitsize and the string-stream size stay under
 * the fuzzer's control.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode itself requires >= 58 bytes; keep enough room for a real
     * R2007 container and object section. */
    if (size < 128)
        return 0;

    /* Make a mutable, NUL-terminated copy so we can splice the version magic
     * and so we never write into libFuzzer's buffer. */
    unsigned char *buf = (unsigned char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Force the R2007 branch of dwg_decode:
     *   VERSION (R_2007) { return decode_R2007 (dat, dwg); }
     * which decodes a Reed-Solomon / decompressed container and drives object
     * decode through obj_string_stream. This also keeps us off the preR13
     * (AC1009/MC0.0) path whose dwg_free double-free is an unrelated bug. */
    const char magic[7] = { 'A','C','1','0','2','1', 0 };
    memcpy(buf, magic, 6);

    /* The PoC's own first bytes contain the AC1015 locator layout. By mutation
     * the fuzzer explores the R2007 section-page/object-map layout from here,
     * driving obj->bitsize (the value obj_string_stream positions str at) to
     * values that push str->byte to or past the decompressed buffer end. We do
     * NOT clamp bitsize/MS fields — those are exactly the controlling fields. */

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* Real public API, same call shape as the reference harness. */
    int err = dwg_decode(&dat, &dwg);

    /* The reference harness returns on >= DWG_ERR_CRITICAL without touching
     * the decoded struct further. We mirror that but, on a successful-enough
     * decode of an R2007 container, exercise an additional region route that
     * no accepted harness drives: walk the decoded objects and resolve their
     * handles. This keeps execution inside the R2007 object graph (the same
     * data obj_string_stream populated) so that on a fixed build the fuzzer
     * explores past the anchored crash. */
    if (err < DWG_ERR_CRITICAL)
      {
        BITCODE_RL bmpsize = 0;
        /* dwg_bmp walks header/thumbnail data populated during decode. */
        (void)dwg_bmp(&dwg, &bmpsize);

        /* Resolve a few handles through the public API to drive the object
         * reference vector that R2007 object decode built. */
        for (unsigned i = 0; i < 8; i++)
          {
            unsigned long absref = (unsigned long)i + 1;
            Dwg_Object *o = dwg_resolve_handle(&dwg, absref);
            if (o)
              {
                /* classify without further mutation of library-owned state */
                (void)o->type;
                (void)o->bitsize;
                (void)o->has_strings;
              }
          }
      }

    /* Single teardown, as the reference harness does; let the library free
     * everything it owns. */
    dwg_free(&dwg);

    free(buf);
    return 0;
}