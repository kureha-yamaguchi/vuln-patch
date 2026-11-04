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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Anchor: mirror the reference harness's bytes->API mapping.
       The PoC is a pre-R13 DWG ("AC1010 ...") routed through dwg_decode,
       whose cleanup path (dwg_free -> dwg_free_preR13_header_vars) is where
       the double-free lives. */
    if (size < 3)
        return 0;

    /* Only drive the DWG path (first bytes "AC..") as the reference does. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
      {
        /* Still exercise the free path on a partially-decoded dwg:
           the control-field / preR13 header-vars cleanup runs regardless
           of critical decode errors, and that is the region under test. */
        dwg_free (&dwg);
        return 0;
      }

    /* Direct route into the crash frame: free the fully-decoded structure.
       This drives dwg_free_object for control and non-control objects,
       dwg_free_preR13_header_vars for pre-R13 files, and the global
       object_ref/handle cleanup where the double-free originates. */
    dwg_free (&dwg);

    /* Explore: re-free the now-zeroed struct. dwg_free NULL-checks many
       pointers but a sibling double-free would require that every freed
       pointer was also nulled; this probes whether cleanup state is left
       consistent after the first teardown. The struct's num_* counters are
       reset by dwg_free, so this should be a no-op for a correct impl. */
    dwg_free (&dwg);

    return 0;
}