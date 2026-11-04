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

/* H6: decode_preR13 — drive AC1010 pre-R13 decode, then exercise a public
 * consumer path (dwg_obj_is_control traversal + dwg_bmp thumbnail extraction)
 * that walks the decoded dwg state, before the anchored dwg_free.
 * Add an ownership-aliasing oracle: object_ref[] entries must each be unique
 * allocations; a handleref owned by two containers (the stated root cause)
 * shows up as a duplicate pointer in the global table. */

static int ptr_cmp (const void *a, const void *b)
{
  const void *pa = *(const void *const *)a;
  const void *pb = *(const void *const *)b;
  if (pa < pb) return -1;
  if (pa > pb) return 1;
  return 0;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Build the pre-R13 container in the harness: force AC1010 magic so the
   * library takes the pre-R13 decode branch (decode_preR13), then splice the
   * fuzz bytes into the section that follows the version magic, so the fuzzer
   * starts inside the right dialect. The controlling fields (handle values,
   * section/record bytes) are given to libFuzzer unclamped. */
  static const char magic[6] = { 'A', 'C', '1', '0', '1', '0' };

  unsigned char *buf;
  size_t total;

  /* Need at least a little payload after the magic to shape sections. */
  if (size < 7)
    return 0;

  total = sizeof (magic) + (size - 6);
  buf = (unsigned char *) malloc (total + 1);
  if (!buf)
    return 0;

  /* Fixed magic selects the pre-R13 path; fuzzer owns everything after. */
  memcpy (buf, magic, sizeof (magic));
  memcpy (buf + sizeof (magic), data + 6, size - 6);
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

  /* NEW ROUTE: walk the decoded objects through a public region function not
   * exercised by other harnesses. This drives the same decoded pre-R13 state
   * deeper before the anchored free. */
  {
    BITCODE_BL i;
    for (i = 0; i < dwg.num_objects; ++i)
      {
        (void) dwg_obj_is_control (&dwg.object[i]);
      }
  }

  /* NEW ROUTE: thumbnail/bmp extraction is a distinct public consumer that
   * traverses dwg state independently of the decode path. */
  {
    BITCODE_RL bmpsize = 0;
    unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
    (void) bmp;
    (void) bmpsize;
  }

  /* ORACLE: single-ownership of handlerefs in the global object_ref table.
   * A correct implementation never stores the SAME allocation twice in
   * object_ref[] (that is exactly the aliasing that produces the double-free
   * in dwg_free). This catches a fix that merely suppressed the header-vars
   * symptom while leaving duplicate pointers in the global table. */
  if (dwg.object_ref && dwg.num_object_refs > 1)
    {
      BITCODE_BL n = dwg.num_object_refs;
      void **arr = (void **) malloc ((size_t) n * sizeof (void *));
      if (arr)
        {
          BITCODE_BL i, cnt = 0;
          for (i = 0; i < n; ++i)
            {
              if (dwg.object_ref[i])
                arr[cnt++] = (void *) dwg.object_ref[i];
            }
          if (cnt > 1)
            {
              qsort (arr, cnt, sizeof (void *), ptr_cmp);
              for (i = 1; i < cnt; ++i)
                {
                  if (arr[i] == arr[i - 1])
                    {
                      fprintf (stderr,
                               "[oracle:objref-alias] duplicate handleref %p "
                               "appears twice in dwg->object_ref (%u refs) — "
                               "single-ownership assumption violated, "
                               "double-free latent in dwg_free\n",
                               arr[i], (unsigned) n);
                      free (arr);
                      /* Do not call dwg_free here: it would double-free and
                       * mask this earlier, more precise diagnosis. */
                      abort ();
                    }
                }
            }
          free (arr);
        }
    }

  /* Anchor: reach dwg_free along this pre-R13 path. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}