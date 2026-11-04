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

/*
 * H9 harness: obj_string_stream in src/decode_r2007.c
 *
 * Route: drive the R2007 decode path (decode_R2007, reached from dwg_decode
 * when the magic is AC1021) so that per-object string-stream handling runs
 * with fuzzer-controlled obj->bitsize / encoded data_size.  obj_string_stream
 * computes str->size from obj->bitsize and reads data_size (with the 0x8000
 * hi_size extension) from the stream without bounding data_size itself against
 * the buffer -- the same trusted-length assumption as the preR13 entities
 * overread.
 *
 * NEW ROUTE vs. the accepted set: this harness forces the AC1021 / R2007
 * dialect so that dwg_decode dispatches into decode_R2007 (not yet exercised
 * by the set), and additionally opens the dwg_block_control() public entry
 * point as a real post-decode route into the region.
 *
 * Anchor: we keep the reference harness's bytes->API mapping exactly --
 * (data,size) is handed to dwg_decode via a Bit_Chain with chain=data,
 * size=size, no re-encoding, no length prefix.  The AC1021 magic is spliced
 * over the first bytes of a working copy so the fuzzer starts inside the
 * right dialect; the remaining PoC/mutation bytes flow unchanged into the
 * header and object fields that matter.
 */

static const char R2007_MAGIC[6] = { 'A', 'C', '1', '0', '2', '1' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires at least 58 bytes and reads the version from the
     first 6 bytes. Give it enough room to progress into the r2007 path. */
  if (size < 128)
    return 0;

  /* Build the container in the harness: working copy whose first 6 bytes are
     the AC1021 magic selecting the R2007 decode branch, with all remaining
     bytes taken verbatim from the fuzz input so mutations drive the r2007
     scaffolding / object bitsize / data_size fields. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';
  memcpy (buf, R2007_MAGIC, sizeof (R2007_MAGIC));

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  int error = dwg_decode (&dat, &dwg);

  /* Drive the decoded state through a public entry point no accepted harness
     calls: dwg_block_control walks the block control object populated during
     decode.  On the fixed build this just exercises the new route. */
  if (error < DWG_ERR_CRITICAL)
    {
      Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
      if (bc)
        {
          /* Oracle: num_entries must not exceed the number of decoded objects.
             Any correct decode cannot report more block-table entries than
             objects it actually created; a violation means a file-supplied
             count was trusted past what the buffer could hold -- the same
             unvalidated-length root cause, caught even if it never overreads. */
          if (bc->num_entries > 0
              && (BITCODE_BL)bc->num_entries > dwg.num_objects + 1)
            {
              fprintf (stderr,
                       "[oracle:block_control_count] num_entries=%u > "
                       "num_objects+1=%u\n",
                       (unsigned)bc->num_entries,
                       (unsigned)(dwg.num_objects + 1));
              abort ();
            }
        }
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}