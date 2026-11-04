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

/* H4: dwg_decode funnels every pre-R13 magic into decode_preR13 with only a
 * size>=58 check. Re-dialect the fuzz input with an alternate pre-R13 version
 * code so the PRE(R_10)/PRE(R_2_0b)/SINCE(R_11) branches derive the
 * entity start/end/size differently, while the fuzzer keeps owning the
 * header fields (dwg_size, entities/blocks/extras offsets) that drive the
 * unchecked copy in decode_preR13_entities. */

static const char *const preR13_magics[] = {
  "AC1.40", "AC1.50", "AC2.10", "AC1001", "AC1002",
  "AC1003", "AC1004", "AC1006", "AC1009",
};
#define N_MAGICS (sizeof (preR13_magics) / sizeof (preR13_magics[0]))

static int
decode_buffer (unsigned char *buf, size_t size, int inspect)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  int err;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  err = dwg_decode (&dat, &dwg);
  if (err < DWG_ERR_CRITICAL && inspect)
    {
      /* walk the decoded block control after a successful pre-R13 decode */
      Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
      volatile const void *sink = (const void *)bc;
      (void)sink;
    }
  dwg_free (&dwg);
  return err;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  char magic[8];
  Dwg_Version_Type orig_ver;
  unsigned char *variant;
  size_t sel;

  if (size < 58 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* 1) classify the input's own version code via the public version API */
  memcpy (magic, data, 6);
  magic[6] = '\0';
  orig_ver = dwg_version_hdr_type (magic);
  if (orig_ver)
    {
      const char *vname = dwg_version_type (orig_ver);
      (void)vname;
    }

  /* 2) alternate pre-R13 dialect: replace the 6-byte magic with another
   *    recognised pre-R13 code; everything else is fuzzer-owned. */
  sel = (size_t)data[size - 1] % N_MAGICS;
  if (orig_ver && memcmp (preR13_magics[sel], magic, 6) == 0)
    sel = (sel + 1) % N_MAGICS;
  {
    Dwg_Version_Type alt
        = dwg_version_hdr_type (preR13_magics[sel]);
    if (alt && alt < R_13b1)
      {
        variant = (unsigned char *)malloc (size);
        if (variant)
          {
            memcpy (variant, data, size);
            memcpy (variant, preR13_magics[sel], 6);
            /* exact-size heap copy so ASan sees any read past dat->size */
            decode_buffer (variant, size, 1);
            free (variant);
          }
      }
  }

  /* 3) anchor: the original bytes, same mapping as the reference harness */
  {
    unsigned char *orig = (unsigned char *)malloc (size);
    if (!orig)
      return 0;
    memcpy (orig, data, size);
    decode_buffer (orig, size, 1);
    free (orig);
  }
  return 0;
}