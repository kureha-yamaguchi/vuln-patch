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

/* H5: drive an R2007 (AC1021) container into dwg_decode so that it takes the
 * decode_R2007 -> read_2007_section_header -> dwg_decode_header_variables ->
 * bit_read_B path, with the fuzzer owning the page/section bytes (so a short
 * Header section over-reads).  After decode, exercise object traversal APIs
 * (dwg_get_first_object / dwg_next_object / dwg_resolve_handle) that the
 * existing harness set does NOT call, opening a new route.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  /* dwg_decode requires at least 58 bytes; need room for magic + fields */
  if (size < 128)
    return 0;

  /* Copy the fuzz input so we can force the R2007 magic into the header while
   * leaving the rest of the bytes (the PoC payload) under fuzzer control.
   * This keeps the PoC's bytes-to-API mapping: we pass (chain,size) straight
   * to dwg_decode, same as the reference harness, only steering the version. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the R2007 version magic "AC1021" so dwg_decode dispatches to
   * decode_R2007 (the sibling entry branch for H5), independent of what the
   * mutated bytes carry.  The remaining header/page/section bytes stay fuzzed
   * so the Header section can be made shorter than the field list. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '2';
  buf[5] = '1';
  /* byte 6 is normally a maintenance/codepage area; leave it fuzzed. */

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: real public API, same mapping as the reference harness. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* New route: walk the decoded object graph.  None of the accepted harnesses
   * call these, and on a fixed build (where the over-read is gone) this drives
   * the decoded R2007 state deeper. */
  {
    Dwg_Object *obj = dwg_get_first_object (&dwg);
    unsigned long guard = 0;
    while (obj && guard < 100000)
      {
        /* touch the handle resolution path */
        if (obj->handle.value)
          (void)dwg_resolve_handle (&dwg, obj->handle.value);
        obj = dwg_next_object (obj);
        guard++;
      }
  }

  dwg_free (&dwg);
  free (buf);
  return 0;
}