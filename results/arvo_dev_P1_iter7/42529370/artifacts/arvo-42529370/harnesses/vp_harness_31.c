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

/* H9: drive the R2007 (AC1021) container path into read_data_section,
 * whose read_data_section/get_section/decompress helpers trust file-controlled
 * page offsets, comp_size and data_size (section->data_size -> calloc, then
 * per-page copies). This is a parallel site to the pre-R13 memcpy root cause.
 *
 * We keep the reference harness byte-to-API mapping for the PoC anchor: the raw
 * (data,size) is passed to dwg_decode exactly as the reference does, so the
 * recorded AC1006 PoC still reaches decode_preR13_entities and crashes on the
 * vulnerable build.
 *
 * The NEW route: we additionally build an AC1021 container from the fuzz bytes
 * and drive it through dwg_decode -> decode_R2007 -> read_data_section, a path
 * no accepted harness walks. We force the magic to AC1021 so this exploration
 * copy can never dispatch into decode_R13_R2000 (the bit_read_B/BB false
 * positive path we must avoid).
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires at least 58 bytes and an "AC" magic. */
  if (size < 128)
    return 0;

  /* ---- Exploration route FIRST: AC1021 / R2007 into read_data_section ---- */
  /* Build an AC1021 container so dwg_decode dispatches to decode_R2007.
   * The fuzzer owns everything after the 6-byte magic: the R2007 file header,
   * section map, page offsets, comp_size and data_size. We splice the fuzz
   * bytes into those fields by copying the whole payload and only pinning the
   * version magic. This keeps us strictly inside the R2007 parser, away from
   * the pre-R13 and R13-R2000 stages. */
  {
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc (n + 1);
    if (buf)
      {
        memcpy (buf, data, n);
        buf[n] = '\0';
        /* Pin the AC1021 (R2007) magic. decode_R2007 reads the R2007 system
         * pages and data sections; read_data_section allocates from the
         * file-controlled data_size and copies per-page sizes. */
        memcpy (buf, "AC1021", 6);

        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = buf;
        dat.size = n;
        dat.byte = 0;
        dat.bit = 0;

        (void)dwg_decode (&dat, &dwg);
        dwg_free (&dwg);
        free (buf);
      }
  }

  /* ---- Anchor: feed the PoC bytes to the API exactly as the reference ---- */
  /* This preserves the recorded PoC's crash on the vulnerable build: raw
   * (data,size) -> dwg_decode, same as examples/llvmfuzz.c. For the AC1006
   * PoC this reaches decode_preR13 -> decode_preR13_entities. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = (unsigned char *)data;
      dat2.size = size;
      dat2.byte = 0;
      dat2.bit = 0;

      if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
        {
          /* Exercise resolve of the decoded refs, a region function not
           * otherwise driven along the R2007 route. */
          dwg_resolve_objectrefs_silent (&dwg2);
        }
      dwg_free (&dwg2);
    }

  return 0;
}