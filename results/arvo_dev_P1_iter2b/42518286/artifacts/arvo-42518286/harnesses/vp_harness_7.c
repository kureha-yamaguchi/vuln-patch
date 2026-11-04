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
#include "out_dxf.h"
#include "out_json.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };

    if (size < 3)
        return 0;
    /* keep the reference harness's byte->API mapping: DWG detected by 'AC' */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    dat.chain = (unsigned char *)data;
    dat.size = size;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: drive the decoded state through public output writers.
       These walk the object tree (dwg_obj_is_control, control objects,
       header vars, handle refs) before we free, exercising the region
       along an output-conversion path no accepted harness takes. */

    /* pick output mode from a payload byte so the fuzzer can steer */
    unsigned char mode = data[2];

    memset (&out_dat, 0, sizeof (out_dat));
    bit_chain_set_version (&out_dat, &dat);
    out_dat.version = dwg.header.version;
    out_dat.from_version = dwg.header.from_version;

    if (mode & 1)
      {
#ifndef DISABLE_DXF
        (void) dwg_write_dxf (&out_dat, &dwg);
#endif
      }
    else
      {
#if !defined(DISABLE_DXF) && !defined(DISABLE_JSON)
        (void) dwg_write_json (&out_dat, &dwg);
#endif
      }

    if (out_dat.chain)
      bit_chain_free (&out_dat);

    /* anchored free: reaches the crash region via the public dwg_free,
       now after the output-writer route has run. */
    dwg_free (&dwg);
    return 0;
}