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
#include "out_dxf.h"

/*
 * H3 harness: dwg_free_object on a pre-R13 ('AC1009' or any pre-R13 'ACxxxx')
 * file whose table sections contain LAYER/STYLE/LTYPE records with nonzero
 * counts.  decode_preR13 builds those table records / entities through
 * dwg_add_handleref / dwg_new_ref, so their refs live in dwg->object_ref[].
 * The per-object free loop in dwg_free (dwg_free_object) frees those refs,
 * and the object_ref[] loop frees them again -> double-free along a different
 * innermost frame than the PoC's header-var free.
 *
 * NEW ROUTE vs. the accepted set:
 *   - we additionally call dwg_encode (a region-neighbouring public API) on
 *     the decoded, partially-populated pre-R13 document BEFORE the anchored
 *     dwg_free.  That drives the same parsed state through code the accepted
 *     harnesses never touch, so on the fixed build the fuzzer can explore
 *     from there; on the vulnerable build the subsequent dwg_free still
 *     exercises the dwg_free_object double-free path.
 *
 * Bytes-to-API mapping is kept identical to the reference harness: we build a
 * pre-R13 DWG container in the harness, splice the whole fuzz input into the
 * table/entity section area, and hand (chain,size) straight to dwg_decode.
 */

/* Fixed pre-R13 version scaffold.  'AC1009' selects header.version < R_13,
   which routes dwg_decode -> decode_preR13 and dwg_free ->
   dwg_free_preR13_header_vars / the pre-R13 object free loop. */
static const char VER_PRER13[] = "AC1009";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* We need at least a little input to shape the table descriptors. */
  if (size < 16)
    return 0;

  /* Build a container that starts inside the pre-R13 dialect.  The first 6
     bytes are the fixed version magic; the fuzzer owns everything after,
     which includes the pre-R13 header layout, the table section descriptors
     (size / count / address for LAYER, STYLE, LTYPE) and the entity section.
     We do NOT clamp counts or offsets: the fuzzer gets the full range so it
     can drive nonzero table counts that make decode_preR13 populate refs. */
  size_t total = 6 + size;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;

  memcpy (buf, VER_PRER13, 6);
  memcpy (buf + 6, data, size);
  buf[total] = '\0';

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Reference harness still frees a partially built dwg on error. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: drive the decoded pre-R13 state through the encoder before
     the anchored free.  This touches region-neighbouring code the accepted
     harnesses never call, and on a fixed build lets the fuzzer explore from
     the encoded state. We own out_dat.chain and free it ourselves. */
  {
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
    bit_chain_set_version (&out_dat, &dat);
    /* Encode may fail on a half-built pre-R13 doc; we don't care about the
       result, only about exercising the path. */
    (void)dwg_encode (&dwg, &out_dat);
    if (out_dat.chain)
      bit_chain_free (&out_dat);
  }

  /* Anchored call: frees the per-object refs (dwg_free_object) and then the
     object_ref[] array -> the H3 double-free site, if present. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}