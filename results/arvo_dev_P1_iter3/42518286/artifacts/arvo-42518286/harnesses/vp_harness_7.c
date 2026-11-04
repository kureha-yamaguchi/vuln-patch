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

static int
cmp_ptr (const void *a, const void *b)
{
  uintptr_t x = (uintptr_t) * (void *const *)a;
  uintptr_t y = (uintptr_t) * (void *const *)b;
  return (x > y) - (x < y);
}

/* H1 oracle: every pointer freed by the global object_ref loop (and the
   acis_sab_hdl loop that follows it) must be uniquely owned. Any duplicate
   means dwg_free's FREE_IF loop will free the same allocation twice. */
static void
check_unique_ref_ownership (Dwg_Data *dwg)
{
  BITCODE_BL n = 0, i;
  BITCODE_BL nr = dwg->object_ref ? dwg->num_object_refs : 0;
  BITCODE_BL na = dwg->acis_sab_hdl ? dwg->num_acis_sab_hdl : 0;
  void **arr;
  if (nr + na == 0 || nr + na > (1u << 22))
    return;
  arr = (void **)malloc ((size_t)(nr + na) * sizeof (void *));
  if (!arr)
    return;
  for (i = 0; i < nr; i++)
    if (dwg->object_ref[i])
      arr[n++] = (void *)dwg->object_ref[i];
  for (i = 0; i < na; i++)
    if (dwg->acis_sab_hdl[i])
      arr[n++] = (void *)dwg->acis_sab_hdl[i];
  qsort (arr, n, sizeof (void *), cmp_ptr);
  for (i = 1; i < n; i++)
    {
      if (arr[i] == arr[i - 1])
        {
          fprintf (stderr,
                   "[oracle:H1-object_ref-alias] pointer %p owned twice by "
                   "object_ref[]/acis_sab_hdl[] (num_object_refs=%u)\n",
                   arr[i], (unsigned)nr);
          free (arr);
          abort ();
        }
    }
  free (arr);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  Bit_Chain out_dat;
  int error;
  BITCODE_BL i;

  if (size < 3 || data[0] != 'A' || data[1] != 'C')
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  memset (&out_dat, 0, sizeof (out_dat));
  /* Same bytes-to-API mapping as the reference harness. */
  dat.chain = (unsigned char *)data;
  dat.size = size;

  error = dwg_decode (&dat, &dwg);

  /* New route: resolve every global handle ref through the public
     ref->object resolver, exercising the object_ref table contents. */
  if (dwg.object_ref && dwg.object_map)
    {
      for (i = 0; i < dwg.num_object_refs; i++)
        {
          Dwg_Object_Ref *ref = dwg.object_ref[i];
          if (ref)
            {
              Dwg_Object *o = dwg_ref_object (&dwg, ref);
              (void)o;
            }
        }
    }

#ifndef DISABLE_DXF
#  ifndef DISABLE_JSON
  /* New route: serialise the decoded (pre-R13) state to JSON, which walks
     header vars and all handle refs before teardown. */
  if (error < DWG_ERR_CRITICAL)
    {
      FILE *fh = fopen ("/dev/null", "w");
      if (fh)
        {
          bit_chain_set_version (&out_dat, &dat);
          out_dat.fh = fh;
          (void)dwg_write_json (&out_dat, &dwg);
          fclose (fh);
          out_dat.fh = NULL;
        }
    }
#  endif
#endif

  /* Oracle on the ownership assumption H1 relies on. */
  check_unique_ref_ownership (&dwg);

  dwg_free (&dwg);
  return 0;
}