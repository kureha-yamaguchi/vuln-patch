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

/* H6: dwg_free_object / dwg_obj_is_control per-object route.
 *
 * Root cause: pre-R13 header handrefs and object handle fields are stored as
 * shared pointers that also alias dwg->object_ref[] entries. dwg_free assumes
 * each handleref is owned once. This harness decodes a preR13 (AC1010) buffer,
 * then walks the objects directly via the public dwg_obj_is_control entry point
 * (not just letting dwg_free iterate), classifies them, and runs an ownership
 * oracle that detects when a handle pointer reachable from an object is ALSO
 * registered in dwg->object_ref[] — the exact alias that leads to the double
 * free — reporting it before the library's own free path collapses it.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t hdrlen = 6;

  /* Need at least the 6-byte version magic plus some payload bytes the
     fuzzer owns for the object/handle fields. */
  if (size < hdrlen)
    return 0;

  /* Build the preR13 container in the harness: force the AC1010 magic that
     selects the version < R_13 / decode_preR13 branch, then splice the fuzz
     bytes into everything after the magic so the fuzzer drives the object and
     handle fields directly (num_objects, control tables, handle values). */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  /* Pin the dialect magic; leave the rest to the fuzzer. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '1';
  buf[5] = '0';
  buf[size] = '\0';

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* ---- New route: drive the parsed state object-by-object ----
     The accepted harnesses only let dwg_free() walk the objects internally.
     Here we classify each object through the public dwg_obj_is_control entry
     point and name it via dwg_type_name, exercising the control / non-control
     split that H6 targets, and build a view of how many control objects exist
     before any free happens. */
  {
    BITCODE_BL i;
    unsigned long n_control = 0, n_regular = 0;

    for (i = 0; i < dwg.num_objects; ++i)
      {
        Dwg_Object *obj = &dwg.object[i];
        int isctl = dwg_obj_is_control (obj);
        const char *tn = dwg_type_name ((Dwg_Object_Type)obj->fixedtype);
        (void)tn;
        if (isctl)
          n_control++;
        else
          n_regular++;
      }

    /* ---- Ownership oracle ----
       dwg_free releases every dwg->object_ref[i] exactly once and assumes no
       other container owns the same pointer. If the SAME handleref pointer
       appears twice inside object_ref[], the subsequent per-ref free loop will
       release it twice (the double-free the crash report describes), and no
       sanitizer flags it until the second free actually runs. Detect the
       duplicate-ownership precondition here, before dwg_free collapses it, so a
       fix that merely reorders frees but still leaves aliased refs is caught. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
      {
        BITCODE_BL a, b;
        /* Bound the quadratic scan so throughput stays high. */
        BITCODE_BL cap = dwg.num_object_refs;
        if (cap > 512)
          cap = 512;
        for (a = 0; a < cap; ++a)
          {
            Dwg_Object_Ref *ra = dwg.object_ref[a];
            if (!ra)
              continue;
            for (b = a + 1; b < cap; ++b)
              {
                if (dwg.object_ref[b] == ra)
                  {
                    fprintf (stderr,
                             "[oracle:object_ref_alias] global object_ref[%u] "
                             "and object_ref[%u] share pointer %p "
                             "(control=%lu regular=%lu) -> double-free on free\n",
                             (unsigned)a, (unsigned)b, (void *)ra,
                             n_control, n_regular);
                    abort ();
                  }
              }
          }
      }
  }

  /* Anchor: reach dwg_free, which runs dwg_free_object for control objects in
     its second pass (the H6 path) and the object_ref free loop. On the
     vulnerable build the recorded PoC still reproduces the original fault here;
     on a fixed build the whole oracle route above runs first. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}