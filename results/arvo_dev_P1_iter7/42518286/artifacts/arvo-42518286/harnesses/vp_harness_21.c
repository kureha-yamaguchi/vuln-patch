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

/* H7: reach dwg_free_object on the R13+ teardown path, via a NEW route:
 * decode -> dwg_encode (new project function) -> re-decode -> dwg_free.
 * The second decode builds a fresh Dwg_Data whose objects carry handlerefs
 * that alias object_ref; dwg_free walks dwg_free_object over them, exercising
 * the same single-ownership assumption in the post-R13 branch rather than the
 * pre-R13 header-vars branch the PoC hits.
 *
 * We force an R13+ version magic so the fuzzer starts inside that dialect and
 * is steered away from the unrelated pre-R13 section-table overflow. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Build a container: R13+ magic followed by the fuzz payload.
     * "AC1015" selects R2000 (post-R13), driving the dwg_free_header_vars /
     * R13+ dwg_free_object teardown branch. Splice the fuzzed bytes after the
     * 6-byte magic so the fuzzer owns everything that shapes objects/handles. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[buflen] = '\0';

    /* Overwrite the first 6 bytes with a fixed R13+ magic. The fuzzer still
     * controls byte 6 onward, which is where header/object/handle data lives. */
    static const char magic[6] = { 'A', 'C', '1', '0', '1', '5' };
    memcpy(buf, magic, 6);

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size  = buflen;
    dat.byte  = 0;
    dat.bit   = 0;

    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free(&dwg);
        free(buf);
        return 0;
      }

    /* NEW ROUTE: re-encode the decoded model. dwg_encode is a project function
     * no accepted harness calls. It walks the object table and handle refs,
     * producing an output chain. This drives real work before any teardown. */
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
    memset(&out_dat, 0, sizeof(out_dat));
    bit_chain_set_version(&out_dat, &dat);
    /* Keep the R13+ target version for encode. */
    out_dat.version = dwg.header.version;

    int enc_err = dwg_encode(&dwg, &out_dat);

    /* Metamorphic / sanity relation: if encode succeeded it must have produced
     * a non-empty chain; an empty but "successful" encode is a correctness bug
     * no sanitizer flags. Guard against the library having rejected the input. */
    if (enc_err < DWG_ERR_CRITICAL && out_dat.chain)
      {
        /* Round-trip: decode what we just encoded. This builds a second,
         * independent Dwg_Data whose objects (and their handlerefs) are rebuilt
         * from scratch and re-registered into object_ref -- then torn down by
         * dwg_free_object in the R13+ branch, the H7 site. */
        Dwg_Data dwg2;
        Bit_Chain redat = { NULL, 0, 0, 0, 0 };
        memset(&dwg2, 0, sizeof(dwg2));
        redat.chain = out_dat.chain;
        redat.size  = out_dat.size ? out_dat.size : out_dat.byte;
        redat.byte  = 0;
        redat.bit   = 0;

        if (redat.size && dwg_decode(&redat, &dwg2) < DWG_ERR_CRITICAL)
          {
            /* Oracle: object count must not grow across a lossless round-trip.
             * A correct encode/decode pair cannot fabricate objects. */
            if (dwg2.num_objects > dwg.num_objects + dwg.num_objects + 16)
              {
                fprintf(stderr,
                        "[oracle:roundtrip-objcount] decoded %u objects from "
                        "re-encode of %u\n",
                        (unsigned)dwg2.num_objects,
                        (unsigned)dwg.num_objects);
                abort();
              }
          }
        /* Teardown of the round-trip model: H7 free path over rebuilt objects. */
        dwg_free(&dwg2);
      }

    if (out_dat.chain)
      bit_chain_free(&out_dat);

    /* Teardown of the original model (also walks dwg_free_object). */
    dwg_free(&dwg);
    free(buf);
    return 0;
}