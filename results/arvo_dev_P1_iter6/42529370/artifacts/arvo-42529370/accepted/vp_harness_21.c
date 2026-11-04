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

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/*
 * H3: preR13 decode followed by preR13 encode (encode_preR13_entities),
 * then re-decode of the emitted buffer (second pass through
 * decode_preR13 / decode_preR13_entities with encoder-produced sizes).
 *
 * Main input mapping is identical to the reference harness: (data, size)
 * is handed to dwg_decode as a Bit_Chain when it starts with "AC".
 * Inputs that do not start with "AC" are wrapped into an AC1006 container
 * so the fuzzer starts inside the preR13 dialect.
 */
int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  Bit_Chain out_dat;
  unsigned char *wrapped = NULL;
  int error;
  unsigned char sel;

  if (size < 2)
    return 0;

  memset (&dat, 0, sizeof (dat));
  memset (&dwg, 0, sizeof (dwg));

  if (data[0] == 'A' && data[1] == 'C')
    {
      dat.chain = (unsigned char *)data;
      dat.size = size;
    }
  else
    {
      /* Build the preR13 container in the harness: AC1006 magic, then
         the fuzz bytes become header/section fields and body. */
      wrapped = (unsigned char *)malloc (size + 6);
      if (!wrapped)
        return 0;
      memcpy (wrapped, "AC1006", 6);
      memcpy (wrapped + 6, data, size);
      dat.chain = wrapped;
      dat.size = size + 6;
    }

  /* selector for the encode target, taken from the tail byte */
  sel = data[size - 1];

  error = dwg_decode (&dat, &dwg);
  if (error >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (wrapped);
      return 0;
    }

  /* Only the preR13 dialect is the subject of this harness. */
  if (dwg.header.from_version >= R_13b1 || !dwg.num_objects || !dwg.object)
    {
      dwg_free (&dwg);
      free (wrapped);
      return 0;
    }

  /* Walk the decoded state through lookup APIs that the encoder relies on. */
  {
    Dwg_Object *blkhdr = dwg_get_first_object (&dwg, DWG_TYPE_BLOCK_HEADER);
    Dwg_Object_Ref *msref = dwg_model_space_ref (&dwg);
    (void)blkhdr;
    (void)msref;
  }

  /* Re-emit as preR13: drives encode_preR13_entities over dwg->object[]
     whose per-entity sizes/addresses came straight from the file. */
  memset (&out_dat, 0, sizeof (out_dat));
  bit_chain_set_version (&out_dat, &dat);
  {
    Dwg_Version_Type target;
    switch (sel & 3)
      {
      case 1:
        target = R_11;
        break;
      case 2:
        target = R_10;
        break;
      default:
        target = dwg.header.from_version;
        break;
      }
    out_dat.version = target;
    out_dat.from_version = dwg.header.from_version;
    dwg.header.version = target;
  }
  out_dat.opts = 0;
  out_dat.fh = NULL;

  error = dwg_encode (&dwg, &out_dat);

  if (error < DWG_ERR_CRITICAL && out_dat.chain)
    {
      size_t written = out_dat.byte + (out_dat.bit ? 1 : 0);
      /* oracle: the encoder must never report a write position past the
         buffer it owns. */
      if (written > out_dat.size)
        {
          fprintf (stderr,
                   "[oracle:encode-pos] encode position %zu exceeds "
                   "buffer size %zu\n",
                   written, (size_t)out_dat.size);
          abort ();
        }
      /* Round-trip: decode the encoder output again, so the
         encoder-written entity section sizes are fed back into
         decode_preR13_entities. */
      if (written >= 58)
        {
          Dwg_Data dwg2;
          Bit_Chain dat2;
          memset (&dwg2, 0, sizeof (dwg2));
          memset (&dat2, 0, sizeof (dat2));
          dat2.chain = out_dat.chain;
          dat2.size = written;
          (void)dwg_decode (&dat2, &dwg2);
          dwg_free (&dwg2);
        }
    }

  if (out_dat.chain)
    free (out_dat.chain);
  dwg_free (&dwg);
  free (wrapped);
  return 0;
}