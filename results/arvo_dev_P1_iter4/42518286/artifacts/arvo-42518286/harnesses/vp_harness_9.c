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
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

/*
 * H6: dwg_free_object double-free sibling probe.
 *
 * Root cause: pre-R13 handlerefs are aliased between the global object_ref
 * array and per-object/handle-var containers; dwg_free assumes each
 * handleref is owned once.  dwg_free walks the objects twice: once for
 * non-control objects, once for control objects (via dwg_obj_is_control).
 * If any control/non-control object's handle fields alias an already-freed
 * pointer, the per-object free path double-frees.
 *
 * Route taken (distinct from the header-var harnesses):
 *   - decode the preR13 buffer with dwg_decode (anchor: same bytes->API map)
 *   - BEFORE the final dwg_free, walk every decoded object and explicitly
 *     exercise dwg_obj_is_control + dwg_type_name on them, driving into the
 *     control-vs-non-control partition that dwg_free_object cleanup relies on
 *   - add an ownership oracle: scan object_ref[] for duplicate pointers,
 *     which is exactly the alias-double-free invariant the sanitizer only
 *     catches at free time.  Reporting it before free gives evidence even
 *     if a fix merely suppresses the symptom in dwg_free.
 *   - then dwg_free to reach dwg_free_object's control pass.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Build the preR13 (AC1010 / R_11) container the fuzzer starts inside.
       We keep the first bytes as the DWG magic so dwg_decode takes the
       preR13 path, then splice the fuzz bytes into the remainder (the object
       / handle fields that matter). We do not clamp those bytes. */
    if (size < 6)
        return 0;

    /* Minimum scaffold: fixed magic + fuzz-controlled payload. If the input
       already carries 'AC10' we honour it as-is (anchors the recorded PoC);
       otherwise force the preR13 version magic so mutations stay in-dialect. */
    unsigned char *buf;
    size_t buflen;

    if (data[0] == 'A' && data[1] == 'C')
      {
        buflen = size;
        buf = (unsigned char *)malloc (buflen);
        if (!buf)
            return 0;
        memcpy (buf, data, buflen);
      }
    else
      {
        /* "AC1010" + fuzz bytes after the magic */
        buflen = size + 6;
        buf = (unsigned char *)malloc (buflen);
        if (!buf)
            return 0;
        memcpy (buf, "AC1010", 6);
        memcpy (buf + 6, data, size);
      }

    dat.chain = buf;
    dat.size = buflen;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* New route: drive the decoded state through the object partition that
       dwg_free's two-pass cleanup depends on, before freeing. This touches
       dwg_obj_is_control / dwg_type_name per object (the control pass that
       dwg_free_object is invoked from for H6). */
    {
      BITCODE_BL i;
      BITCODE_BL n_ctrl = 0;
      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          int is_ctrl = dwg_obj_is_control (obj);
          /* touch the type-name path (depth-3 uncovered helper) */
          const char *tn = dwg_type_name ((Dwg_Object_Type)obj->type);
          (void)tn;
          if (is_ctrl)
            n_ctrl++;
        }
      (void)n_ctrl;
    }

    /* Ownership oracle: the root cause is that the same handleref pointer is
       registered twice. If object_ref[] contains a duplicate non-NULL
       pointer, dwg_free's object_ref loop will double-free it. This is the
       exact invariant a correct implementation must preserve; report it
       explicitly so a fix that only masks the ASan symptom is still caught. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
      {
        BITCODE_BL i, j;
        /* keep the scan bounded for speed */
        BITCODE_BL n = dwg.num_object_refs;
        if (n > 4096)
            n = 4096;
        for (i = 0; i < n; ++i)
          {
            void *pi = (void *)dwg.object_ref[i];
            if (!pi)
                continue;
            for (j = i + 1; j < n; ++j)
              {
                if ((void *)dwg.object_ref[j] == pi)
                  {
                    fprintf (stderr,
                             "[oracle:dup_object_ref] object_ref[%u] and "
                             "object_ref[%u] alias the same handleref %p "
                             "(double-free on cleanup)\n",
                             (unsigned)i, (unsigned)j, pi);
                    abort ();
                  }
              }
          }
      }

    /* Now take the real cleanup path, reaching dwg_free_object's control
       pass (H6). */
    dwg_free (&dwg);
    free (buf);
    return 0;
}