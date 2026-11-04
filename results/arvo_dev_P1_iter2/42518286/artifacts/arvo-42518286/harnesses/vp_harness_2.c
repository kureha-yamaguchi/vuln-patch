#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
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

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* Walk the decoded object table through the exported classifier APIs that
   dwg_free itself relies on (dwg_obj_is_control, dwg_type_name).  This is
   the state dwg_free later splits into "non-control first, control last";
   if decoding left a half-freed / inconsistent table (e.g. an internal
   dwg_free from dwg_new_ref during decode), touching it here exposes it
   before teardown. */
static unsigned
walk_objects (Dwg_Data *dwg)
{
  BITCODE_BL i;
  unsigned controls = 0;
  if (!dwg->object)
    return 0;
  for (i = 0; i < dwg->num_objects; i++)
    {
      Dwg_Object *obj = &dwg->object[i];
      const char *name;
      if (dwg_obj_is_control (obj))
        controls++;
      name = dwg_type_name (obj->fixedtype);
      if (name)
        {
          volatile size_t l = strlen (name);
          (void)l;
        }
    }
  return controls;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  int error;

  /* Same bytes-to-API mapping as the reference harness: raw buffer,
     DWG detected by the "AC" magic. */
  if (size <= 2 || data[0] != 'A' || data[1] != 'C')
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  error = dwg_decode (&dat, &dwg);

  /* New route: classify every decoded object through the public
     classifier APIs, regardless of whether decoding reported a critical
     error (the reference harness frees immediately in that case). */
  (void)walk_objects (&dwg);

  if (error < DWG_ERR_CRITICAL && dwg.object)
    {
      /* Re-walk: classification must be stable / side-effect free. */
      unsigned c1 = walk_objects (&dwg);
      unsigned c2 = walk_objects (&dwg);
      if (c1 != c2)
        {
          fprintf (stderr,
                   "[oracle:is_control_stable] control count %u != %u\n",
                   c1, c2);
          abort ();
        }
    }

  dwg_free (&dwg);
  return 0;
}