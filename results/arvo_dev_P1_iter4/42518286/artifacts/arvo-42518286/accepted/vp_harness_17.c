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

/* public API we use, declared in dwg.h:
   dwg_decode, dwg_free, dwg_add_handleref, dwg_resolve_handleref,
   dwg_obj_is_control, dwg_object_to_object */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 8)
    return 0;

  /* Anchor: same bytes->API mapping as the reference harness.
     The DWG path requires chain[0]=='A' && chain[1]=='C'; the PoC and this
     harness want the preR13 ('AC1010') branch, so force the magic while
     leaving the rest fuzzer-controlled. */
  {
    unsigned char *buf = (unsigned char *) malloc (size);
    if (!buf)
      return 0;
    memcpy (buf, data, size);
    /* Force the preR13 version magic 'AC1010' so decode_preR13 is taken. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '0';

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }
    free (buf);
  }

  /* EXPLORE (H4): dwg_add_handleref hands out handleref pointers that both
     the header-var decode and the global object_ref array register.  Drive
     the SAME decoded document through additional dwg_add_handleref calls,
     deliberately re-using handle values carved from the fuzz bytes to force
     duplicate/aliasing refs, then resolve them (walks object_ref), then free.
     This probes whether an added-then-registered ref is uniquely owned. */
  {
    /* Carve controlling handle fields from the fuzz bytes.  Give libFuzzer
       the whole range; do not clamp to "safe" values. */
    BITCODE_H ref;
    unsigned int i;
    unsigned long absref;
    int code;

    /* Use bytes past the forced magic as handle/code material. */
    size_t off = 6;

    for (i = 0; i < 6 && off + 4 <= size; i++, off += 4)
      {
        absref = (unsigned long) data[off]
                 | ((unsigned long) data[off + 1] << 8)
                 | ((unsigned long) data[off + 2] << 16)
                 | ((unsigned long) data[off + 3] << 24);
        /* handle code: 0..5 range typical; derive but don't restrict badly */
        code = (int) (data[off] & 0x0f);

        /* Add a handleref into the (decoded) dwg.  This registers a new ref
           in dwg->object_ref via dwg_new_ref internally.  Passing the same
           absref repeatedly exercises the duplicate-ref ownership path. */
        ref = dwg_add_handleref (&dwg, code, (BITCODE_RLL) absref, NULL);

        /* Resolve walks dwg->object_ref: forces the library to look up the
           ref we just added against the global array (a different route into
           the touched region than the header-var decode path). */
        if (ref)
          (void) dwg_resolve_handleref (ref, NULL);

        /* Add the very same handle again to deliberately create an alias
           candidate; a correct impl must still own each ref exactly once. */
        ref = dwg_add_handleref (&dwg, code, (BITCODE_RLL) absref, NULL);
        if (ref)
          (void) dwg_resolve_handleref (ref, NULL);
      }

    /* Touch the object/object_ref arrays through public accessors so the
       fuzzer gets coverage into dwg_obj_is_control / dwg_object_to_object
       before teardown. */
    for (i = 0; i < dwg.num_objects; i++)
      {
        Dwg_Object *obj = &dwg.object[i];
        (void) dwg_obj_is_control (obj);
        (void) dwg_object_to_object (obj);
      }
  }

  /* Teardown: the double-free (if present) fires here, now reached along a
     path where extra/aliasing handlerefs were added post-decode. */
  dwg_free (&dwg);
  return 0;
}