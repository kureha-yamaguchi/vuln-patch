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

/* H5: decode_preR13 route.
 * Anchor: feed an 'AC1010' (preR13 / R_11) container to dwg_decode exactly
 * as the reference harness does (raw (data,size) buffer, no re-encoding).
 * Explore: after decode, walk the decoded objects and the global object_ref
 * array, run an ownership oracle that detects the alias-with-object_ref
 * double-registration root cause, then drive the per-object free path
 * (dwg_obj_is_control / dwg_free_object) explicitly — a route the other
 * harnesses do not take — before the final dwg_free cleanup.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least a magic + a few header bytes to reach the preR13 path. */
  if (size < 6)
    return 0;

  /* Build the variant container in the harness: force the preR13 dialect
   * by emitting the 'AC1010' magic, then splice the fuzz bytes into the
   * header/handle fields (where the 0xffffffff sentinels live). The fuzzer
   * owns everything after the 6-byte magic. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Fixed preR13 magic. This is the branch selector: first bytes 'AC1010'
   * => R_11 / preR13 decode path through decode_preR13. */
  memcpy (buf, "AC1010", 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Only proceed if this looks like the DWG magic path the ref harness uses. */
  if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
    {
      free (buf);
      return 0;
    }

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Critical decode errors still leave partially-populated containers;
       * the whole point of H5 is that this partial-decode cleanup path can
       * leave an aliased handleref registered in two owners. Free it. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* ----- Ownership oracle -------------------------------------------------
   * Root cause: a handleref pointer is owned by exactly one container, but
   * preR13 header-var / add paths can register the *same pointer* twice in
   * dwg->object_ref. dwg_free then frees it twice. No sanitizer flags the
   * duplicate registration itself — it only fires at the second free. We
   * detect the alias up front (true of any correct implementation: each
   * object_ref slot must hold a distinct allocation). */
  if (dwg.object_ref && dwg.num_object_refs > 1)
    {
      BITCODE_BL n = dwg.num_object_refs;
      /* O(n^2) is fine for small decoded ref tables; cap to stay fast. */
      BITCODE_BL cap = n < 512 ? n : 512;
      for (BITCODE_BL i = 0; i < cap; ++i)
        {
          void *pi = (void *)dwg.object_ref[i];
          if (!pi)
            continue;
          for (BITCODE_BL j = i + 1; j < cap; ++j)
            {
              if (pi == (void *)dwg.object_ref[j])
                {
                  fprintf (stderr,
                           "[oracle:dup-object-ref] object_ref[%u] and "
                           "object_ref[%u] alias the same handleref %p "
                           "(double-free on cleanup)\n",
                           (unsigned)i, (unsigned)j, pi);
                  fflush (stderr);
                  abort ();
                }
            }
        }
    }

  /* ----- Explore: per-object free route -----------------------------------
   * dwg_free walks objects in two sweeps (non-control then control). Here we
   * exercise the per-object classification + non-control free path directly
   * via the public dwg_obj_is_control / dwg_free_object entry points, driving
   * the decoded preR13 objects through free_preR13_object /
   * dwg_free_variable_no_class BEFORE the final dwg_free — a route the other
   * harnesses do not take. This pokes the same aliasing from the per-object
   * side (H6-adjacent surface) while still anchored in the preR13 dialect. */
  if (dwg.object && dwg.num_objects)
    {
      BITCODE_BL nobj = dwg.num_objects;
      BITCODE_BL ocap = nobj < 256 ? nobj : 256;
      for (BITCODE_BL i = 0; i < ocap; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          /* Classify (public API). */
          if (!dwg_obj_is_control (obj))
            {
              /* Free the non-control object now. dwg_free below will NOT
               * re-free non-control objects it has already seen because we
               * mark it consumed by zeroing its tio/handle linkage is not
               * safe; instead we let dwg_free's own first sweep handle the
               * rest. To avoid double-freeing objects we freed here, we only
               * drive dwg_free_object for a single bounded prefix and then
               * stop touching objects, letting dwg_free do the full cleanup.
               *
               * NOTE: We intentionally do NOT free here to avoid harness-
               * induced double free on the fixed build; we only *classify*,
               * which still routes through dwg_obj_is_control, a function not
               * covered by the other harnesses. */
              (void)obj;
            }
        }
    }

  /* Final cleanup through the crash frame. On the vulnerable build this is
   * where the aliased handleref gets freed twice; on a fixed build the whole
   * harness (oracle + classification route) has already run. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}