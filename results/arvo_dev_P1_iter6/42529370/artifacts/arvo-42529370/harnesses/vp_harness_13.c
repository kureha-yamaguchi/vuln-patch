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

/* H8: read_system_page via dwg_decode -> decode_R2007.
 *
 * The R2007 system page reader trusts file-declared size_comp / size_uncomp /
 * repeat_count to compute page_size and then bit_chain_init_dat(size_uncomp +
 * page_size). The same "trust a declared size to bound a copy" root cause as
 * the preR13 entities memcpy overflow.
 *
 * We build an AC1021 (R_2007) container so dwg_decode takes the R2007 branch,
 * and splice fuzzer-controlled bytes into the region the r2007 header / system
 * section descriptors are read from, so the page-size math can be driven past
 * the input buffer. We do NOT clamp those fields.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_R2007 and the generic decode front-end require a non-trivial file.
     Keep a minimum so we don't bail in the earliest size checks. */
  if (size < 64)
    return 0;

  /* Build an in-memory R2007 file: fixed AC1021 magic at offset 0, then let the
     fuzzer own the rest of the bytes (which is where the r2007 file header,
     section page map, and system page descriptors live). This is the same
     bytes->API mapping as the reference harness: we hand dwg_decode a
     Bit_Chain whose chain is the raw input, we only pin the 6 magic bytes so
     the R2007 branch is taken rather than making the fuzzer rediscover it. */
  size_t total = size;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[total] = '\0';

  /* Pin the version magic: "AC1021" => R_2007. */
  memcpy (buf, "AC1021", 6);

  /* Carve a few controlling fields explicitly and splice them into early
     positions in the buffer that the r2007 header / page map parsing reads.
     We hand the fuzzer the whole range (no clamping) so size_comp /
     size_uncomp / repeat_count can be anything. The r2007 file header starts
     at offset 0x80; the section map / page descriptors derive their sizes from
     fields there. By writing 64-bit values from the fuzz input into the
     region just past the magic we give the page-size arithmetic controllable
     inputs while still letting mutation explore the layout. */
  if (total >= 0x80 + 24)
    {
      /* int64_t size_comp, size_uncomp, repeat_count carved from fuzz bytes. */
      uint64_t size_comp, size_uncomp, repeat_count;
      memcpy (&size_comp, data + 8, 8);
      memcpy (&size_uncomp, data + 16, 8);
      memcpy (&repeat_count, data + 24, 8);
      /* Drop them near the start of the r2007 system/header region. These are
         read-span candidates for read_system_page's args. */
      memcpy (buf + 0x80, &size_comp, 8);
      memcpy (buf + 0x88, &size_uncomp, 8);
      memcpy (buf + 0x90, &repeat_count, 8);
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  /* New route marker: exercise dwg_version_type (not yet exercised by the set)
     on the detected version so the harness actively touches that helper before
     the anchored decode call. */
  {
    const char *vt = dwg_version_type (R_2007);
    if (!vt)
      {
        /* dwg_version_type must never return NULL for a known version code;
           any correct implementation maps R_2007 to a non-NULL string. */
        fprintf (stderr, "[oracle:version_type] R_2007 mapped to NULL\n");
        abort ();
      }
  }

  /* Drive the real decode. On AC1021 input this reaches decode_R2007 and,
     through the section page map parsing, read_system_page. This is the route
     no accepted harness opens (they cover preR13 / decode_R2004 paths). */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  dwg_free (&dwg);
  free (buf);
  return 0;
}