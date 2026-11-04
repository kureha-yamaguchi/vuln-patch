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
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

/* Enforce NUL-termination for text inputs, as the reference harness does. */
static unsigned char *
dup_nul (const uint8_t *data, size_t size)
{
  unsigned char *copy = (unsigned char *) malloc (size + 1);
  if (!copy)
    return NULL;
  memcpy (copy, data, size);
  copy[size] = '\0';
  return copy;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 3)
    return 0;

  /*
   * ROUTE: drive the fuzz bytes through a text-based input parser
   * (dwg_read_dxf / dwg_read_json) which builds a Dwg_Data, then free it
   * with dwg_free.  This reaches dwg_free along the R13+ / generic branch
   * -> dwg_free_header_vars, dwg_free_object, dwg_free_summaryinfo,
   * dwg_free_appinfo, dwg_free_filedeplist, dwg_free_security, etc.
   * which the DWG-decode anchored harnesses do not exercise.
   *
   * The PoC (AC1010...) is still fed to dwg_decode exactly as the
   * reference harness maps it, so it keeps anchoring the double-free site.
   */

  if (data[0] == 'A' && data[1] == 'C')
    {
      /* Anchor: exact reference mapping for the recorded DWG PoC. */
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *) data;
      dat.size = size;
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
      return 0;
    }

#ifndef DISABLE_JSON
  if (data[0] == '{')
    {
      /* JSON input route into the free region. */
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      unsigned char *copy = dup_nul (data, size);
      if (!copy)
        return 0;
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = copy;
      dat.size = size + 1;
      if (dwg_read_json (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          free (copy);
          return 0;
        }
      dwg.opts |= DWG_OPTS_INJSON;
      /* dwg_free traverses header_vars / object_ref / objects built by the
         JSON reader - a different owner-population path for the same refs. */
      dwg_free (&dwg);
      free (copy);
      return 0;
    }
#endif

#ifndef DISABLE_DXF
  {
    /* DXF input route into the free region - the uncovered generic path:
       dwg_free_header_vars / dwg_free_object / dwg_free_summaryinfo ... */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *copy = dup_nul (data, size);
    if (!copy)
      return 0;
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = copy;
    dat.size = size + 1;
    if (dwg_read_dxf (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (copy);
        return 0;
      }
    dwg_free (&dwg);
    free (copy);
    return 0;
  }
#endif

  return 0;
}