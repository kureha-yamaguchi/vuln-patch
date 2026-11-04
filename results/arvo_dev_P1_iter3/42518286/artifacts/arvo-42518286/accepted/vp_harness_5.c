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

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Is ref owned by the global object_ref[] table? */
static int
in_global_refs (const Dwg_Data *dwg, const Dwg_Object_Ref *ref)
{
  BITCODE_BL i;
  if (!dwg->object_ref)
    return 0;
  for (i = 0; i < dwg->num_object_refs; i++)
    if (dwg->object_ref[i] == ref)
      return 1;
  return 0;
}

/* Every slot of object_ref[] must be a distinct allocation, otherwise the
   global-ref loop in dwg_free frees the same pointer twice. */
static void
check_unique_global_refs (const Dwg_Data *dwg)
{
  BITCODE_BL i, j;
  BITCODE_BL n = dwg->num_object_refs;
  if (!dwg->object_ref || n > 4096)
    return;
  for (i = 0; i < n; i++)
    {
      if (!dwg->object_ref[i])
        continue;
      for (j = i + 1; j < n; j++)
        if (dwg->object_ref[i] == dwg->object_ref[j])
          {
            fprintf (stderr,
                     "[oracle:dup-global-ref] object_ref[%u] == object_ref[%u]"
                     " (%p) after dwg_add_handleref\n",
                     (unsigned)i, (unsigned)j, (void *)dwg->object_ref[i]);
            abort ();
          }
    }
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  size_t tail;
  unsigned nrefs, k;
  const unsigned char *p;

  /* Same bytes-to-API mapping as the reference harness: only DWG input,
     raw buffer, no re-encoding. */
  if (size < 3 || data[0] != 'A' || data[1] != 'C')
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));

  (void)dwg_decode (&dat, &dwg);

  /* Carve handle-ref parameters from the tail of the input (read-only;
     the decoder already consumed the whole buffer unchanged). */
  nrefs = (unsigned)(data[size - 1] & 0x0f) + 1;
  tail = (size - 1) / 6;
  if (nrefs > tail)
    nrefs = (unsigned)tail;
  p = data + size - 1 - (size_t)nrefs * 6;

  for (k = 0; k < nrefs; k++, p += 6)
    {
      Dwg_Object_Ref *ref;
      const Dwg_Object *obj = NULL;
      BITCODE_RC code = (BITCODE_RC)(p[0] & 0x0f);
      unsigned long value = (unsigned long)p[1]
                            | ((unsigned long)p[2] << 8)
                            | ((unsigned long)p[3] << 16)
                            | ((unsigned long)p[4] << 24);
      unsigned char sel = p[5];

      if ((sel & 0x80) && dwg.object && dwg.num_objects)
        obj = &dwg.object[(sel & 0x7f) % dwg.num_objects];

      /* Repeated calls with possibly identical (code,value) to probe
         whether the helper hands out an already-owned ref twice. */
      ref = dwg_add_handleref (&dwg, code, value, obj);
      if (!ref)
        continue;
      if (!in_global_refs (&dwg, ref))
        {
          /* caller-owned ref: we are the unique owner */
          free (ref);
        }
      check_unique_global_refs (&dwg);
    }

  dwg_free (&dwg);
  return 0;
}