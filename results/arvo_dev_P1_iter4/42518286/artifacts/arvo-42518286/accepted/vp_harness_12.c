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

/* H1 route-variant for dwg_free_preR13_header_vars.
 *
 * Anchor: feed (data,size) verbatim to dwg_decode exactly like the reference
 * harness (DWG magic path 'AC..'), which dispatches to decode_preR13 for the
 * 'AC1010' (R_11 / preR13) dialect and populates dwg->object_ref and the
 * preR13 header-variable handrefs via dwg_new_ref / dwg_add_handleref.
 *
 * Divergence: before the terminal dwg_free, we drive the same decoded Dwg
 * through dwg_encode (a different consumer of the aliased object_ref array),
 * which exercises the handleref ownership assumptions along a route the
 * accepted free-only harnesses do not take.  Then dwg_free() reaches
 * dwg_free_preR13_header_vars and the object_ref free loop.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Need at least the version magic the preR13 dispatch keys off of.
       The reference harness only requires size>2 and chain[0]=='A',
       chain[1]=='C'; keep that so the PoC remains a valid seed. */
    if (size <= 2)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Anchor: verbatim bytes-to-API mapping, no re-encoding, no length prefix. */
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: re-serialise the freshly decoded Dwg.  dwg_encode walks the
       object_ref array and the (preR13) header-variable handrefs; if a
       handleref is aliased across the header vars and object_ref, the encoder
       visits the shared pointer here before dwg_free would release it twice.
       We intentionally do not clamp or sanitise any field; libFuzzer owns the
       controlling handle words carved by the decoder from the input. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        bit_chain_set_version (&out_dat, &dat);
        /* keep the output version in the preR13 family where possible by
           inheriting the parsed input version; the encoder decides. */
        (void)dwg_encode (&dwg, &out_dat);
        /* out_dat.chain is owned by us: free the serialised buffer only,
           never anything the library still owns inside dwg. */
        if (out_dat.chain)
            bit_chain_free (&out_dat);
    }

    /* Terminal: reach dwg_free -> dwg_free_preR13_header_vars + object_ref
       free loop, the double-free site under study. */
    dwg_free (&dwg);

    return 0;
}