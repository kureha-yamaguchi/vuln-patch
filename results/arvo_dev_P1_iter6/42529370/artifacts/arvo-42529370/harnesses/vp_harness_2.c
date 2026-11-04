#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * H3: preR13 decode followed by preR13 encode.
 *
 * The input bytes are handed to dwg_decode exactly as the reference
 * harness does (dat.chain = data, dat.size = size), so the recorded PoC
 * stays a valid seed. If decoding survives, the decoded object vector
 * (whose entity sizes/addresses come straight from the untrusted file) is
 * re-emitted through dwg_encode with a preR13 target version. That drives
 * encode_preR13_entities over the decoded objects. The encoder's output
 * is then decoded again, so decode_preR13_entities is fed section sizes
 * that the encoder computed.
 */

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
  int error;
  unsigned char mode;

  if (size < 58 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* Choose an encode target variant from the trailing byte. The bytes
     themselves are not modified. */
  mode = data[size - 1];

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  error = dwg_decode (&dat, &dwg);
  if (error >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* Only the preR13 dialect is the target of this harness. */
  if (dwg.header.from_version >= R_13b1 || !dwg.object || !dwg.num_objects)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* Pick the preR13 target version. By default keep the source version.
     Optionally re-target to another preR13 version so the encoder's
     version-dependent sentinel/section logic varies. */
  switch (mode & 3)
    {
    case 1:
      dwg.header.version = R_11;
      break;
    case 2:
      dwg.header.version = R_10;
      break;
    case 3:
      dwg.header.version = R_2_0b;
      break;
    default:
      dwg.header.version = dwg.header.from_version;
      break;
    }

  memset (&out_dat, 0, sizeof (out_dat));
  bit_chain_set_version (&out_dat, &dat);
  out_dat.version = dwg.header.version;
  out_dat.from_version = dwg.header.from_version;
  out_dat.chain = NULL;
  out_dat.size = 0;
  out_dat.byte = 0;
  out_dat.bit = 0;

  error = dwg_encode (&dwg, &out_dat);

  if (error < DWG_ERR_CRITICAL && out_dat.chain && out_dat.byte >= 58
      && out_dat.byte <= out_dat.size)
    {
      /* Re-decode what the encoder produced: sizes written by
         encode_preR13_entities feed back into decode_preR13_entities. */
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      size_t outlen = out_dat.byte;
      unsigned char *copy = (unsigned char *)malloc (outlen);
      if (copy)
        {
          memcpy (copy, out_dat.chain, outlen);
          memset (&dwg2, 0, sizeof (dwg2));
          dat2.chain = copy;
          dat2.size = outlen;
          if (copy[0] == 'A' && copy[1] == 'C')
            (void)dwg_decode (&dat2, &dwg2);
          dwg_free (&dwg2);
          free (copy);
        }
    }

  if (out_dat.chain)
    free (out_dat.chain);
  dwg_free (&dwg);
  return 0;
}