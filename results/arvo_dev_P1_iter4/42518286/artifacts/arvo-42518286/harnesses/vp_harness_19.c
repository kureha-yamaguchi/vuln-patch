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
 *
 * Root cause: pre-R13 header-var handrefs alias entries in dwg->object_ref,
 * so the same pointer is released twice during dwg_free (once via the header
 * vars, once via the object_ref loop).
 *
 * New route / new evidence:
 *   - We build a preR13 ('AC1010') container in the harness and splice the
 *     fuzz tail into the header region, so the fuzzer starts inside the right
 *     dialect instead of discovering it.
 *   - Before cleanup we run an OWNERSHIP ORACLE: we scan dwg->object_ref[] for
 *     duplicate (aliased) pointers. A correct decoder must register each
 *     allocated handleref in object_ref exactly once; two identical non-NULL
 *     pointers means the free-once assumption of dwg_free is already violated.
 *     This fires even on a build that merely suppressed the ASan symptom.
 *   - We also exercise a public entry point not used by accepted harnesses:
 *     dwg_bmp(), which walks the decoded (preR13) structures, giving a
 *     distinct route through the region before dwg_free runs.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;
  BITCODE_RL w = 0, h = 0;

  /* Minimum needed for the 6-byte magic + a few header bytes. */
  if (size < 8)
    return 0;

  /* Build the preR13 container: force the 'AC1010' magic so the library takes
     the dwg->header.version < R_13 branch (decode_preR13), then let the
     fuzzer own the tail bytes that populate the header handle fields. */
  buflen = size + 8;
  buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;

  memcpy (buf, "AC1010", 6);
  /* A space separator mirrors the recorded PoC layout. */
  buf[6] = ' ';
  buf[7] = ' ';
  /* Splice the raw fuzz bytes into the header/body region. The fuzzer's
     mutations of the seed PoC vary the 0xffffffff sentinel handle fields that
     drive dwg_new_ref / dwg_add_handleref registration. */
  memcpy (buf + 8, data, size);
  buf[buflen] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* OWNERSHIP ORACLE: the same assumption dwg_free makes (each handleref is
     owned by exactly one container and freed once). If the preR13 decode
     registered the same pointer twice into the global object_ref array, the
     free-once invariant is already broken regardless of whether ASan later
     observes the double free. Report it directly. */
  if (dwg.object_ref && dwg.num_object_refs > 1)
    {
      BITCODE_BL i, j;
      BITCODE_BL n = dwg.num_object_refs;
      /* Bound the O(n^2) scan so the harness stays fast. */
      if (n > 4096)
        n = 4096;
      for (i = 0; i < n; ++i)
        {
          Dwg_Object_Ref *ri = dwg.object_ref[i];
          if (!ri)
            continue;
          for (j = i + 1; j < n; ++j)
            {
              if (dwg.object_ref[j] == ri)
                {
                  fprintf (stderr,
                           "[oracle:aliased-objref] object_ref[%u] and "
                           "object_ref[%u] share pointer %p "
                           "(free-once invariant violated)\n",
                           (unsigned)i, (unsigned)j, (void *)ri);
                  /* Do NOT dwg_free here: the aliasing makes cleanup itself
                     a double free. Abort to flag the precondition. */
                  abort ();
                }
            }
        }
    }

  /* New route: drive the decoded preR13 structures through a public entry
     point no accepted harness uses (dwg_bmp walks the thumbnail / header
     region of the decoded dwg). This exercises the region before cleanup. */
  {
    unsigned char *bmp = dwg_bmp (&dwg, &w, &h);
    (void)bmp; /* owned by dwg; do not free */
    (void)w;
    (void)h;
  }

  /* Anchor: cleanup drives dwg_free -> dwg_free_preR13_header_vars and the
     object_ref loop, reproducing the family of the original crash along this
     distinct entry route. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}