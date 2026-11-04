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

/* Route into the R2007 decode path (decode_R2007 -> read_r2007_* ->
 * obj_string_stream) by presenting an AC1021 container, while preserving
 * the reference harness's byte-to-API mapping: we hand (data,size) to
 * dwg_decode via a Bit_Chain whose chain points at a buffer that starts
 * with the fuzzed/overridden magic and carries the remaining fuzz bytes
 * verbatim. The fuzzer controls the version field (so it can also keep the
 * preR13 "AC1006" anchor) and all downstream bytes that become bitsize /
 * data_size in the per-object string stream. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough to be a plausible DWG and to control the version bytes. */
  if (size < 64)
    return 0;

  /* The reference harness only enters dwg_decode when the first two bytes
     are 'A','C'. We want to steer toward the R2007 branch, but we must not
     re-encode the PoC: the PoC already begins with "AC1006". We therefore
     keep the caller's bytes as-is for the body, and only *force* the version
     magic region when the fuzzer selects the R2007 variant via a carve byte.

     Carve one selector byte from the tail (does not disturb the header the
     way the reference harness consumes it: dwg_decode reads magic from the
     front). */
  uint8_t selector = data[size - 1];

  /* Build an in-memory copy we can safely modify. The library may write into
     dwg but treats dat->chain as input; we own this buffer and free it after. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Two routes, chosen by the selector so the single PoC seed can anchor at
     the preR13 site AND mutations can jump into the R2007 string-stream site:

       - low bit set  -> force AC1021 magic (R2007): drive decode_R2007 and
                          the per-object string stream (H9).
       - low bit clear -> leave the fuzzer's own magic (keeps the "AC1006"
                          preR13 anchor intact for the recorded PoC). */
  if (selector & 1)
    {
      /* R2007 magic. dwg_version_hdr_type maps "AC1021" -> R_2007. */
      memcpy (buf, "AC1021", 6);
      /* Keep the byte right after the 6-char magic as the fuzzer set it; the
         r2007 file-header parser reads subsequent fields (maps, sections,
         object bitsize/data_size) which obj_string_stream trusts unchecked. */
    }
  else
    {
      /* Preserve the fuzzer's leading bytes exactly so the PoC's "AC1006"
         preR13 path reproduces the anchor. Only guarantee the 'AC' gate that
         the reference harness checks (dat.chain[0]=='A' && [1]=='C'). */
      if (!(buf[0] == 'A' && buf[1] == 'C'))
        {
          free (buf);
          return 0;
        }
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decoder. For the R2007 selector this dispatches to
     decode_R2007 and exercises obj_string_stream with fuzzer-controlled
     bitsize/data_size; for the other selector it exercises the preR13 anchor.
     Either way we never re-implement the API. */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  /* The library owns everything it allocated inside dwg; release it. */
  dwg_free (&dwg);

  /* We own buf. dwg_decode copies/points into it but after dwg_free nothing
     references it. */
  free (buf);
  return 0;
}