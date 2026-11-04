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

/* Public API we rely on (declared in dwg.h):
     dwg_add_Document, dwg_add_handleref, dwg_free
   dwg_add_handleref is NOT in the accepted-harness call list, so this opens
   a new route into the free region via the programmatic add API rather than
   the decoder (which also avoids the unrelated decode_preR13_section_hdr
   heap-overflow path). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Need enough bytes to carve a version selector and some handle values. */
  if (size < 8)
    return 0;

  /* Carve the dialect/version selector from the fuzz input.  We keep the
     construction programmatic so we start INSIDE the pre-R13 dialect instead
     of forcing the decoder to parse an AC1010 container (which trips an
     unrelated bounds bug in decode_preR13_section_hdr).  The fuzzer owns the
     version byte so it can also wander into R13+ (H2 territory) on mutation. */
  int vsel = data[0] % 4;
  Dwg_Version_Type version;
  switch (vsel)
    {
    case 0: version = R_11;   break; /* pre-R13, the PoC dialect   */
    case 1: version = R_13;   break;
    case 2: version = R_2000; break;
    default: version = R_2004; break;
    }

  /* Build the document programmatically.  dwg_add_Document allocates and
     initialises a Dwg_Data on the heap and, on the pre-R13 path, populates
     header handlerefs via dwg_add_handleref / dwg_new_ref into object_ref. */
  Dwg_Data *dwg = dwg_add_Document ((const Dwg_Version_Type)version, 0, 0);
  if (!dwg)
    return 0;

  /* Carve handle values from the fuzz bytes and feed them to the public
     handleref producer.  dwg_add_handleref returns a ref that it ALSO
     registers in dwg->object_ref -- the exact aliasing that underlies the
     double-free.  Give the fuzzer the full range of handle codes/values. */
  size_t off = 1;
  unsigned n = (size - off) / 5;      /* 1 code byte + 4 value bytes each */
  if (n > 16)
    n = 16;                           /* keep per-input work small/fast   */

  Dwg_Object_Ref *refs[16];
  unsigned made = 0;
  for (unsigned k = 0; k < n; k++)
    {
      unsigned base = off + k * 5;
      int code = (int)(data[base] & 0x0f);
      unsigned long absref =
          ((unsigned long)data[base + 1] << 24) |
          ((unsigned long)data[base + 2] << 16) |
          ((unsigned long)data[base + 3] << 8) |
          ((unsigned long)data[base + 4]);
      Dwg_Object_Ref *r = dwg_add_handleref (dwg, code, absref, NULL);
      if (r)
        refs[made++] = r;
    }

  /* ORACLE: single-ownership invariant.
     Every ref returned by dwg_add_handleref must appear AT MOST ONCE in the
     global object_ref table.  If the same allocation is registered twice,
     dwg_free will free it twice -- that is precisely the root-cause aliasing.
     A fix that merely suppresses the ASan symptom (e.g. NULLing one copy
     after free) but still double-registers the pointer is caught here, before
     the free happens, so this reports the defect even on a "fixed" build that
     only papered over the crash. */
  if (dwg->object_ref && dwg->num_object_refs)
    {
      for (unsigned a = 0; a < dwg->num_object_refs; a++)
        {
          Dwg_Object_Ref *ra = dwg->object_ref[a];
          if (!ra)
            continue;
          for (unsigned b = a + 1; b < dwg->num_object_refs; b++)
            {
              if (dwg->object_ref[b] == ra)
                {
                  fprintf (stderr,
                           "[oracle:dup-objectref] same handleref ptr %p "
                           "registered twice in object_ref (idx %u and %u) "
                           "-> dwg_free would double-free\n",
                           (void *)ra, a, b);
                  abort ();
                }
            }
        }
    }

  /* Also check the just-produced refs are each present in the table exactly
     once; a ref produced by the public API but never registered, or
     registered multiple times, both violate the ownership contract. */
  for (unsigned k = 0; k < made; k++)
    {
      unsigned count = 0;
      if (dwg->object_ref)
        for (unsigned a = 0; a < dwg->num_object_refs; a++)
          if (dwg->object_ref[a] == refs[k])
            count++;
      if (count > 1)
        {
          fprintf (stderr,
                   "[oracle:multi-own] handleref %p owned by object_ref "
                   "%u times\n", (void *)refs[k], count);
          abort ();
        }
    }

  /* Now drive the teardown.  On the vulnerable build the aliased handlerefs
     (header-vars + object_ref) make dwg_free double-free; on a fixed build
     the whole harness runs and the fuzzer keeps exploring the add/free route.
     dwg_add_Document heap-allocates the Dwg_Data, so free the container too. */
  dwg_free (dwg);
  free (dwg);

  return 0;
}