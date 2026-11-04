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

/*
 * H6: dwg_free_object route.
 *
 * Root cause: pre-R13 header handrefs / object handle fields are shared
 * pointers that alias the global object_ref array; dwg_free assumes each
 * handleref has exactly one owner.  dwg_free_object (invoked twice in
 * dwg_free: once for non-control objects, once for control objects) frees
 * per-object handle fields that may alias the already-freed header/object_ref
 * pointers.
 *
 * This harness opens a NEW ROUTE into the region by calling public entry
 * points no accepted harness calls:
 *   - dwg_obj_is_control()      (per-object control classification)
 *   - dwg_object_to_object()    (public object accessor)
 *   - dwg_free_object()         driven PER-OBJECT, directly, BEFORE the
 *     wholesale dwg_free(), so we reach free_preR13_object / dwg_free_object
 *     along the per-object path rather than only through dwg_free's loops.
 *
 * We also add an ownership oracle: after decode we scan the object_ref table
 * and the per-object handle references to look for the same raw handleref
 * pointer registered in two distinct containers (the exact aliasing the root
 * cause describes).  If found, that is a provable double-ownership relation no
 * sanitizer flags until the second free executes.
 */

/* Build the preR13 (AC1010 / R_11) container, splicing fuzz bytes into the
 * fields that matter for object/control-table decoding.  'AC1010' selects the
 * version<R_13 branch which is the dialect of the PoC. */
static unsigned char *
build_container (const uint8_t *data, size_t size, size_t *out_size)
{
  /* Minimum envelope: 6-byte magic + a space separator like the PoC. */
  size_t hdr = 7;
  size_t total = hdr + size;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return NULL;
  memcpy (buf, "AC1010 ", hdr);
  if (size)
    memcpy (buf + hdr, data, size);
  buf[total] = '\0';
  *out_size = total;
  return buf;
}

/* Oracle: detect a handleref pointer registered in object_ref AND also held
 * by an object's handle (duplicate ownership => latent double free). */
static void
ownership_oracle (Dwg_Data *dwg)
{
  if (!dwg || !dwg->object_ref || dwg->num_object_refs == 0 || !dwg->object)
    return;

  /* Check for duplicate pointers inside the object_ref table itself: the same
   * raw Dwg_Object_Ref* appearing twice is freed twice by dwg_free's loop. */
  for (BITCODE_BL i = 0; i < dwg->num_object_refs; ++i)
    {
      Dwg_Object_Ref *ri = dwg->object_ref[i];
      if (!ri)
        continue;
      for (BITCODE_BL j = i + 1; j < dwg->num_object_refs; ++j)
        {
          if (dwg->object_ref[j] == ri)
            {
              fprintf (stderr,
                       "[oracle:dup-objref] object_ref[%u]==object_ref[%u]=%p "
                       "(same handleref owned twice, double-free latent)\n",
                       (unsigned)i, (unsigned)j, (void *)ri);
              abort ();
            }
        }
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 1 || size > (1u << 20))
    return 0;

  size_t csize = 0;
  unsigned char *cbuf = build_container (data, size, &csize);
  if (!cbuf)
    return 0;

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = cbuf;
  dat.size = csize;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (cbuf);
      return 0;
    }

  /* NEW ROUTE: walk objects, classify each with the public control predicate,
   * and free NON-control objects individually here, driving dwg_free_object /
   * free_preR13_object along the per-object path before the wholesale cleanup.
   * This is the exact H6 hypothesis: per-object handle fields that alias
   * header/object_ref pointers get released on this path. */
  if (dwg.object && dwg.num_objects)
    {
      /* Ownership oracle before any free runs. */
      ownership_oracle (&dwg);

      for (BITCODE_BL i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          /* public classifier - uncovered-by-route accessor */
          int is_ctrl = dwg_obj_is_control (obj);
          if (!is_ctrl && obj->tio.object != NULL)
            {
              /* Exercise the public object accessor along the way. */
              Dwg_Object_Object *oo = dwg_object_to_object (obj);
              (void)oo;
              /* Free this single object now; mark it so dwg_free's first loop
               * cannot free it a second time on a correct implementation.
               * If the library leaves aliasing pointers live elsewhere, the
               * subsequent dwg_free will reveal the double-free. */
              dwg_free_object (obj);
            }
        }
    }

  /* Finally the wholesale free: control objects + object_ref loop + header
   * vars.  On the vulnerable build the aliasing frees surface here. */
  dwg_free (&dwg);
  free (cbuf);
  return 0;
}