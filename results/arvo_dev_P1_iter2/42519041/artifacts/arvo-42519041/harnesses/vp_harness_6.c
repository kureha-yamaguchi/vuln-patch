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
 * Route: anchor on dwg_decode (same bytes-to-API mapping as the reference
 * harness), then diverge into dwg_encode (public API in encode.h, NOT in the
 * accepted-harness call list).  dwg_encode re-serializes the decoded
 * Dwg_Data, which re-walks the header-variables region through a different
 * code path than the decoder.  A second dwg_decode of the encoded buffer
 * drives the same region again from freshly-produced bytes.
 *
 * Metamorphic check: a correct decode->encode->decode round-trip must not
 * silently change the DWG version code of the header.  Guarded so inputs the
 * library rejects never produce a false positive.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Same gate as the reference harness: DWG magic 'AC'. */
  if (size < 3 || data[0] != 'A' || data[1] != 'C')
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  memset (&dwg, 0, sizeof (dwg));

  /* ANCHOR: original crash path. Same mapping as reference harness. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* Remember the parsed version to validate the round-trip later. */
  Dwg_Version_Type decoded_version = dwg.header.version;
  Dwg_Version_Type decoded_from = dwg.header.from_version;

  /* DIVERGE: re-encode the decoded model.  dwg_encode walks the same
   * header-variable region from the opposite direction, serializing the
   * state the decoder produced; this is a new route into the touched code. */
  Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
  bit_chain_set_version (&out_dat, &dat);
  out_dat.version = dwg.header.version ? dwg.header.version : dat.version;
  out_dat.from_version = dwg.header.from_version;

  int enc_err = dwg_encode (&dwg, &out_dat);

  if (enc_err < DWG_ERR_CRITICAL && out_dat.chain && out_dat.size > 2)
    {
      /* Re-decode the freshly encoded buffer: drives the region again from
       * library-produced bytes (a path the PoC never exercises). */
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = out_dat.chain;
      dat2.size = out_dat.size;
      dat2.byte = 0;
      dat2.bit = 0;
      dat2.version = out_dat.version;
      dat2.from_version = out_dat.from_version;

      int dec2 = dwg_decode (&dat2, &dwg2);

      if (dec2 < DWG_ERR_CRITICAL)
        {
          /* Metamorphic oracle: a lossless decode/encode/decode round-trip
           * must preserve the DWG version.  A disagreement means the encoder
           * emitted a header the decoder reads back as a different version,
           * i.e. the re-serialized header is inconsistent with the model it
           * came from.  Only fire when both ends decoded cleanly. */
          if (dwg2.header.version != decoded_version
              && decoded_version != 0
              && dwg2.header.version != 0)
            {
              fprintf (stderr,
                       "[oracle:roundtrip-version] decode/encode/decode "
                       "changed header.version %d -> %d (from_version %d)\n",
                       (int)decoded_version, (int)dwg2.header.version,
                       (int)decoded_from);
              abort ();
            }
        }
      dwg_free (&dwg2);
    }

  if (out_dat.chain)
    free (out_dat.chain);
  dwg_free (&dwg);
  return 0;
}