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
 * H9: dwg_encode_header_variables sibling route.
 *
 * Route (new vs. accepted set): decode the fuzzed DWG, then drive the ENCODE
 * path via dwg_encode(&dwg, &out_dat).  Before encoding we clear HANDSEED and
 * the BLOCK_RECORD fields so dwg_encode_header_variables takes its
 * "minimal or broken DXF" branch (the one guarded by `if (!_obj->HANDSEED)`),
 * which lowers dat->from_version and then walks the whole header_variables.spec
 * field list over a Bit_Chain whose size the encoder grows generically.  The
 * mirror of the faulting decode reader runs the same unchecked bit_* helper
 * logic over state carved from the decoded (and fuzzer-mutated) header_vars.
 *
 * New project function called that the accepted set does not:
 *   dwg_encode  (encode-side entry point)
 * plus bit_chain_set_version / bit_chain_free used for an in-memory out chain.
 *
 * Anchor: bytes-to-API mapping is unchanged from the reference harness — we
 * hand (data,size) straight to dwg_decode as a DWG magic 'AC...' buffer.
 */

extern int dwg_encode (Dwg_Data *restrict dwg, Bit_Chain *restrict dat);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };

    /* dwg_decode requires at least 58 bytes and the 'AC' magic prefix. */
    if (size < 58)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    memset (&dwg, 0, sizeof (dwg));

    /* ANCHOR: same bytes-to-API mapping as the reference harness. */
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /*
     * EXPLORE: force dwg_encode_header_variables down its "minimal/broken DXF"
     * branch by clearing HANDSEED, and corrupt the BLOCK_RECORD anchors so the
     * spec walk runs with the mutated / undersized header_vars state the
     * fuzzer owns.  We do NOT clamp these to anything safe.
     */
    dwg.header_vars.HANDSEED = NULL;
    dwg.header_vars.BLOCK_RECORD_MSPACE = NULL;
    dwg.header_vars.BLOCK_RECORD_PSPACE = NULL;

    /* Drive the encode path into dwg_encode_header_variables. */
    memset (&out_dat, 0, sizeof (out_dat));
    bit_chain_set_version (&out_dat, &dat);

    (void) dwg_encode (&dwg, &out_dat);

    if (out_dat.chain)
        bit_chain_free (&out_dat);

    dwg_free (&dwg);
    return 0;
}