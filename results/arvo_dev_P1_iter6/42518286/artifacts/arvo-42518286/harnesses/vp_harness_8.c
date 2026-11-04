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

/* H5: dwg_new_ref / object_ref growth on pre-R13 (AC1010) decode.
 *
 * Root cause: pre-R13 header-var refs created by dwg_add_handleref/dwg_new_ref
 * are registered in dwg->object_ref[]. dwg_free frees them once via
 * dwg_free_preR13_header_vars and again in the object_ref[] loop.
 *
 * This harness anchors on the PoC's own dispatch (leading 'AC' -> dwg_decode),
 * but builds a pre-R13 container whose table/entity count fields are spliced
 * from the fuzz bytes so that object_ref[] grows past its initial capacity.
 * It then drives the decoded dwg through dwg_encode (a route into the region
 * not taken by the accepted harnesses) before dwg_free.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 16)
    return 0;

  /* Build a pre-R13 'AC1010' container. We anchor on the recorded PoC's
   * bytes-to-API mapping: the whole buffer is handed to dwg_decode as the
   * file image, and the leading "AC1010" magic steers header.version < R_13
   * and decode_preR13 exactly as the PoC does.
   *
   * We force the magic (so the fuzzer always starts inside the pre-R13
   * dialect) and splice the remaining fuzz bytes into the header fields that
   * decide the table/entity counts, giving libFuzzer the full range of those
   * controlling values so object_ref[] can grow.
   */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the pre-R13 magic. "AC1010" selects R_11-era decode. */
  const char magic[6] = { 'A', 'C', '1', '0', '1', '0' };
  memcpy (buf, magic, 6);
  /* Keep byte 6 as a separator space like the PoC (first bytes: "AC1010 ..."). */
  buf[6] = ' ';

  /* The pre-R13 header holds section offsets/counts right after the magic.
   * The fuzzer owns these: we deliberately do NOT clamp them, so the table
   * and entity counts can be large and force object_ref[] reallocation in
   * dwg_new_ref. We leave the carved count bytes wherever they fell from the
   * fuzz input (bytes 7..) untouched so mutation drives the growth. */

  Dwg_Data dwg;
  Bit_Chain dat;
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Oracle: no object_ref[] entry may alias another (a fix for the double-free
   * must ensure header-var refs and object_ref[] entries do not point at the
   * same freed storage). If two distinct object_ref slots hold the identical
   * non-NULL pointer, dwg_free will free it twice regardless of any NULLing
   * confined to the header-var spec. This catches a fix that only suppressed
   * the reported header-var symptom but left the object_ref aliasing. */
  if (dwg.object_ref && dwg.num_object_refs > 1)
    {
      BITCODE_BL n = dwg.num_object_refs;
      /* bound the quadratic scan to keep the harness fast */
      if (n > 4096)
        n = 4096;
      for (BITCODE_BL i = 0; i < n; ++i)
        {
          Dwg_Object_Ref *ri = dwg.object_ref[i];
          if (!ri)
            continue;
          for (BITCODE_BL j = i + 1; j < n; ++j)
            {
              if (dwg.object_ref[j] == ri)
                {
                  fprintf (stderr,
                           "[oracle:object_ref_alias] object_ref[%u] and "
                           "object_ref[%u] alias the same ref %p; dwg_free "
                           "would double-free it\n",
                           (unsigned)i, (unsigned)j, (void *)ri);
                  abort ();
                }
            }
        }
    }

  /* New route: drive the decoded, pre-R13 state through dwg_encode before
   * freeing. The accepted harnesses only decode+free; encoding the partially
   * built pre-R13 document re-walks object_ref[] and the header vars along a
   * code path those harnesses never enter, while still landing in the same
   * free region afterwards. */
  {
    Bit_Chain out_dat;
    memset (&out_dat, 0, sizeof (out_dat));
    bit_chain_set_version (&out_dat, &dat);
    /* keep the pre-R13 target version so encode exercises the same dialect */
    dwg.header.version = dwg.header.from_version;
    (void)dwg_encode (&dwg, &out_dat);
    if (out_dat.chain)
      bit_chain_free (&out_dat);
  }

  /* Anchor: the same dwg_free that frames the recorded crash, on a document
   * whose object_ref[] was grown by the carved counts. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}