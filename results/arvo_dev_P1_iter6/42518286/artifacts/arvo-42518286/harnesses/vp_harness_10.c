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
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/* H6: drive the DXF importer (dxf_read / dwg_read_dxf) with an old $ACADVER
   so header.version < R_13 and dwg_free takes the preR13 header-vars free on
   refs that are also registered in object_ref[].  Route not taken by any
   existing harness: dwg_read_dxf + dwg_free via in_dxf. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *copy;

    if (size < 1)
        return 0;

    /* If the fuzzer produced a genuine DWG ('AC...') or JSON ('{') blob, keep
       the reference harness's exact byte-to-API mapping so the recorded PoC
       and its mutations still reach the anchored crash site.  Everything else
       goes down the DXF route we are exploring. */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        dat.chain = (unsigned char *)data;
        dat.size = size;
        memset (&dwg, 0, sizeof (dwg));
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
        dwg_free (&dwg);
        return 0;
      }
    if (size > 1 && data[0] == '{')
      {
        copy = malloc (size + 1);
        if (!copy)
            return 0;
        memcpy (copy, data, size);
        copy[size] = '\0';
        dat.chain = copy;
        dat.size = size + 1;
        memset (&dwg, 0, sizeof (dwg));
        if (dwg_read_json (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            free (copy);
            return 0;
          }
        dwg.opts |= DWG_OPTS_INJSON;
        dwg_free (&dwg);
        free (copy);
        return 0;
      }

    /* --- DXF exploration route (H6) --- */

    /* Fixed container: HEADER section pinning $ACADVER to AC1009 (R_12, < R_13)
       so dwg_free_preR13_header_vars is selected.  The fuzzer owns the header
       variable names/values and the trailing bytes, which decide how many
       header handle-refs dwg_read_dxf installs via dwg_add_handleref. */
    static const char prefix[] =
        "  0\r\nSECTION\r\n"
        "  2\r\nHEADER\r\n"
        "  9\r\n$ACADVER\r\n"
        "  1\r\nAC1009\r\n";
    static const char suffix[] =
        "  0\r\nENDSEC\r\n"
        "  0\r\nEOF\r\n";

    size_t plen = sizeof (prefix) - 1;
    size_t slen = sizeof (suffix) - 1;
    size_t total = plen + size + slen + 1;

    copy = malloc (total);
    if (!copy)
        return 0;

    memcpy (copy, prefix, plen);
    /* Splice the raw fuzz bytes into the header-variable field region.  These
       become the $CLAYER/$CELTYPE/$TEXTSTYLE/$DIMSTYLE handle-var names and
       values that dwg_add_handleref turns into refs also stored in
       object_ref[] -- the aliasing the preR13 free assumes it owns. */
    memcpy (copy + plen, data, size);
    memcpy (copy + plen + size, suffix, slen);
    copy[plen + size + slen] = '\0';

    dat.chain = copy;
    dat.size = plen + size + slen + 1; /* include NUL, like enforce_null_termination */
    dat.byte = 0;
    dat.bit = 0;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_read_dxf (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        /* reference harness still frees the partially built dwg here */
        dwg_free (&dwg);
        free (copy);
        return 0;
      }

    /* Successful (or soft-error) decode: free exercises the preR13 header-vars
       free against object_ref[] -- the H6 double-free surface. */
    dwg_free (&dwg);
    free (copy);
    return 0;
}