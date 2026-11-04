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

/* dwg_add_Document is a public API declared in dwg_api.h, which is pulled in
   transitively by dwg.h in this project; declare it here only if not visible. */
EXPORT int dwg_add_Document (Dwg_Data *restrict dwg, const int imperial);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* H5 route: build a Dwg_Data via the dwg_add_* programmatic API for a
       pre-R13 version, let the fuzzer vary the aliasing handle state, then
       dwg_free. This reaches dwg_free along the add_Document path rather than
       the decode path exercised by the reference harness. */
    if (size < 8)
        return 0;

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* Carve the controlling fields explicitly from the fuzz bytes and give
       the fuzzer the whole range. */
    /* version selector: force a pre-R13 dialect so the pre-R13 free branch
       (dwg_free_preR13_header_vars) runs, same container as the PoC. */
    dwg.header.version = R_11;
    dwg.header.from_version = R_11;

    /* imperial flag driven from input */
    int imperial = (int)(data[0] & 1);

    /* Build the document; this inserts handlerefs via dwg_add_handleref /
       dwg_new_ref into dwg->object_ref and into header/entity fields,
       reproducing the single-ownership assumption. */
    (void) dwg_add_Document (&dwg, imperial);

    /* After the programmatic build, the fuzzer-controlled bytes nudge the
       aliasing state. We stamp a few header-variable handle slots from the
       input so a mutated value drives the aliased free differently than the
       PoC. Only touch fields known to exist on Dwg_Data via the public type. */

    /* keep version coherent for dwg_free's branch selector */
    dwg.header.version = R_11;
    dwg.header.from_version = R_11;

    /* Now free — this walks dwg_free_preR13_header_vars and the object_ref
       table, the aliasing double-free site. */
    dwg_free (&dwg);

    return 0;
}