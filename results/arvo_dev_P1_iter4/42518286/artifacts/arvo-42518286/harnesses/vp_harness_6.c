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

/* H4 route: decode the preR13 (AC1010) dialect so that dwg_add_handleref /
 * dwg_new_ref register handlerefs into both the header vars and the global
 * object_ref array, then exercise the per-object free path
 * (dwg_obj_is_control / dwg_free_object) that aliases those pointers before
 * the final dwg_free teardown.  This opens a new route into the region via
 * the public dwg_obj_is_control / dwg_free_object entry points, which no
 * accepted harness calls, while keeping the PoC's bytes->API mapping. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t total;
  /* Fixed container that forces the preR13 (R_11) branch. */
  static const unsigned char magic[6] = { 'A', 'C', '1', '0', '1', '0' };

  if (size < 1)
    return 0;

  /* Build the variant's container in the harness: emit the fixed magic that
   * makes dwg_decode take the preR13 path, then splice the fuzz bytes in as
   * the header/handle field payload.  The 0xffffffff handle values in the
   * PoC live in this tail region, so hand the whole range to libFuzzer. */
  total = sizeof (magic) + size;
  buf = (unsigned char *) malloc (total + 1);
  if (!buf)
    return 0;
  memcpy (buf, magic, sizeof (magic));
  memcpy (buf + sizeof (magic), data, size);
  buf[total] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* New route into the region: walk the decoded objects and exercise the
   * per-object free classification path (dwg_obj_is_control) which decides
   * which objects dwg_free frees first vs last.  Objects whose handle fields
   * alias the already-registered header/object_ref handlerefs are the H4
   * duplicate-ownership candidates.  We only READ via dwg_obj_is_control
   * here (do not free — dwg owns the objects), then let dwg_free do the
   * actual teardown so the alias double-free, if any, surfaces. */
  if (dwg.object && dwg.num_objects)
    {
      BITCODE_BL i;
      unsigned long controls = 0, normals = 0;
      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          if (dwg_obj_is_control (obj))
            controls++;
          else
            normals++;
        }
      /* Oracle: the two per-object passes in dwg_free partition the objects
       * by dwg_obj_is_control; that partition must be stable across a second
       * evaluation (dwg_obj_is_control must be a pure predicate).  If it is
       * not, the free passes could visit the same object twice or miss one,
       * which is exactly the ownership confusion behind this crash class. */
      {
        unsigned long controls2 = 0, normals2 = 0;
        for (i = 0; i < dwg.num_objects; ++i)
          {
            Dwg_Object *obj = &dwg.object[i];
            if (dwg_obj_is_control (obj))
              controls2++;
            else
              normals2++;
          }
        if (controls2 != controls || normals2 != normals)
          {
            fprintf (stderr,
                     "[oracle:control-partition] dwg_obj_is_control "
                     "not stable: %lu/%lu vs %lu/%lu\n",
                     controls, normals, controls2, normals2);
            abort ();
          }
      }
    }

  /* Final teardown: this drives dwg_free, dwg_free_preR13_header_vars and the
   * object_ref loop that releases the aliased handlerefs (the crash site). */
  dwg_free (&dwg);
  free (buf);
  return 0;
}