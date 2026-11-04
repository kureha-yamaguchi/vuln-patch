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

/* Walk decoded objects: resolve each handle back through the object map
   (dwg_resolve_handle), and check that no top-level entity was recorded at
   an address past the end of the input buffer, which would mean the
   per-entity decoder trusted a file-declared length beyond dat->size. */
static void
inspect_objects (Dwg_Data *dwg, size_t insize)
{
  BITCODE_BL i;
  if (!dwg->object)
    return;
  for (i = 0; i < dwg->num_objects; i++)
    {
      Dwg_Object *obj = &dwg->object[i];
      if (obj->handle.value)
        {
          Dwg_Object *o = dwg_resolve_handle (dwg, obj->handle.value);
          (void)o;
        }
      if (obj->supertype == DWG_SUPERTYPE_ENTITY
          && obj->address < 0x40000000 && obj->address > insize)
        {
          fprintf (stderr,
                   "[oracle:preR13-entity-addr] entity %u at 0x%zx beyond "
                   "input size 0x%zx\n",
                   (unsigned)i, (size_t)obj->address, insize);
          abort ();
        }
    }
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;

  if (size < 8 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* 1) Variant route: same bytes, but force the R_11 dialect (AC1009) so
        the sentinel + decode_entity_preR13 per-entity path is taken, with
        all header/entity size fields still fuzzer-controlled. */
  {
    char magic[8];
    Dwg_Version_Type v;
    memcpy (magic, data, 6);
    magic[6] = '\0';
    v = dwg_version_hdr_type (magic);
    if (v && v < R_13b1)
      {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            int err;
            memcpy (copy, data, size);
            memcpy (copy, "AC1009", 6);
            memset (&dwg, 0, sizeof (dwg));
            memset (&dat, 0, sizeof (dat));
            dat.chain = copy;
            dat.size = size;
            err = dwg_decode (&dat, &dwg);
            if (err < DWG_ERR_CRITICAL)
              inspect_objects (&dwg, size);
            dwg_free (&dwg);
            free (copy);
          }
      }
  }

  /* 2) Anchor route: the recorded PoC exactly as the reference harness maps
        it — raw (data, size) straight into dwg_decode. */
  {
    memset (&dwg, 0, sizeof (dwg));
    memset (&dat, 0, sizeof (dat));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* Drive the resolver once more over the live object graph. */
        dwg_resolve_objectrefs_silent (&dwg);
        inspect_objects (&dwg, size);
      }
    dwg_free (&dwg);
  }

  return 0;
}