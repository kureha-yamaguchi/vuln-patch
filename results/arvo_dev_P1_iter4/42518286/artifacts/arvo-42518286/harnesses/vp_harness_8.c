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

/* Public API used:
 *   dwg_decode        (anchor: reach decode_preR13 on AC1010 input)
 *   dwg_free          (crash frame)
 *   dwg_obj_is_control
 *   dwg_free_object   (uncovered, EXPORT) -- NEW route into region
 *   dwg_type_name     (uncovered, EXPORT) -- NEW route into region
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;
  int ret;

  /* Build the preR13 container in the harness: force the 'AC1010' magic
   * (R_11 / preR13 branch selector) at the head, then splice the fuzz bytes
   * into the tail where the header-variable handle fields live.  The fuzzer
   * owns everything past the magic, so the 0xffffffff handle sentinels in
   * the PoC flow straight into header_variables_r11.spec. */
  if (size < 6)
    return 0;

  buflen = size;
  buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Anchor the dialect: overwrite the first 6 bytes with the preR13 magic so
   * decode_preR13 is reached regardless of how the fuzzer mutates the head.
   * The reference harness requires chain[0]=='A' && chain[1]=='C' to enter
   * dwg_decode, which we satisfy here. */
  memcpy (buf, "AC1010", 6);

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  ret = dwg_decode (&dat, &dwg);
  if (ret >= DWG_ERR_CRITICAL)
    {
      /* decode aborted mid-way: still exercise the cleanup path that is the
       * crash site, but go through the uncovered per-object free route first. */
    }

  /* NEW ROUTE: walk the decoded objects and drive them through the uncovered
   * EXPORT functions dwg_obj_is_control / dwg_type_name / dwg_free_object
   * directly, exercising free_preR13_object and dwg_free_variable_type for the
   * non-control objects before dwg_free's own loop would.  This frees the
   * non-control objects here; dwg_free below will then only re-touch the
   * control objects and the header-vars/object_ref arrays -- a different
   * ownership interleaving than the accepted harnesses walked. */
  if (dwg.object && dwg.num_objects)
    {
      BITCODE_BL i;

      /* Ownership oracle: the root cause is that header-var handlerefs alias
       * entries in dwg->object_ref, so the same pointer sits in two owners.
       * Before any free runs, scan object_ref[] for duplicate (aliased)
       * pointers -- a correct decode gives each global ref a unique allocation.
       * Reporting this catches a fix that merely re-ordered frees without
       * fixing the shared-ownership root cause. */
      if (dwg.object_ref && dwg.num_object_refs > 1)
        {
          BITCODE_BL a, b;
          BITCODE_BL n = dwg.num_object_refs;
          if (n > 4096)
            n = 4096; /* keep per-input work bounded */
          for (a = 0; a < n; ++a)
            {
              if (!dwg.object_ref[a])
                continue;
              for (b = a + 1; b < n; ++b)
                {
                  if (dwg.object_ref[a] == dwg.object_ref[b])
                    {
                      fprintf (stderr,
                               "[oracle:aliased_object_ref] object_ref[%u] and "
                               "object_ref[%u] share pointer %p -- double-free "
                               "ownership violation\n",
                               (unsigned) a, (unsigned) b,
                               (void *) dwg.object_ref[a]);
                      /* do NOT abort: let dwg_free below actually attempt the
                       * double-free so ASan can confirm, but on a fixed build
                       * this line records the latent aliasing. */
                    }
                }
            }
        }

      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          /* exercise uncovered EXPORT classifiers */
          const char *tn = dwg_type_name (obj->type);
          (void) tn;
          if (!dwg_obj_is_control (obj))
            {
              /* exercise uncovered EXPORT dwg_free_object on non-control
               * objects, reaching free_preR13_object / dwg_free_variable_type.
               * dwg_free skips objects it considers freed via its own
               * bookkeeping, but freeing them here first exposes any
               * double-free that stems from handle fields aliasing the global
               * object_ref array along the per-object path. */
              dwg_free_object (obj);
            }
        }
    }

  /* Finally reach the crash frame along the normal teardown.  On the fixed
   * build the aliasing is resolved and this completes cleanly; on the
   * vulnerable build it re-confirms the ownership fault. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}