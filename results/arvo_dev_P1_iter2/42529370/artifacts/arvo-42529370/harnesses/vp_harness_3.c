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

/* Classify the magic exactly like dwg_decode does, through the public
   version-table API. */
static Dwg_Version_Type
classify_magic (const unsigned char *buf, size_t size)
{
  char magic[8];
  if (size < 7)
    return R_INVALID;
  memset (magic, 0, sizeof (magic));
  memcpy (magic, buf, 6);
  if (memcmp (buf, "AC103-4", 7) == 0)
    magic[6] = '4';
  return dwg_version_hdr_type (magic);
}

/* One decode pass. When preset_version is non-zero the target version is
   preset in both Dwg_Data and Bit_Chain, which takes the
   "target version already set" branch inside dwg_decode. */
static void
decode_pass (unsigned char *buf, size_t size, Dwg_Version_Type expect,
             Dwg_Version_Type preset_version)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  int err;

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = size;
  if (preset_version != R_INVALID)
    {
      dwg.header.version = preset_version;
      dat.version = preset_version;
    }

  err = dwg_decode (&dat, &dwg);
  if (err < DWG_ERR_CRITICAL)
    {
      /* Oracle: a successful decode must record the version that the
         public magic classifier reports for the very same bytes. */
      if (expect != R_INVALID && dwg.header.from_version != expect)
        {
          fprintf (stderr,
                   "[oracle:from_version] decode=%d classifier=%d\n",
                   (int)dwg.header.from_version, (int)expect);
          abort ();
        }
      /* Oracle: every decoded object slot must be indexed by its position. */
      if (dwg.object)
        {
          BITCODE_BL i;
          for (i = 0; i < dwg.num_objects; i++)
            {
              if (dwg.object[i].index != i)
                {
                  fprintf (stderr,
                           "[oracle:obj_index] object[%u].index=%u\n",
                           (unsigned)i, (unsigned)dwg.object[i].index);
                  abort ();
                }
            }
        }
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  unsigned char *buf;
  Dwg_Version_Type v;

  if (size < 3 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* Exact-size heap copy, bytes unchanged: same mapping as the reference
     harness, but every out-of-bounds read hits a redzone. */
  buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* New route: classify via the public version-table API first. */
  v = classify_magic (buf, size);
  if (v == R_INVALID)
    {
      free (buf);
      return 0;
    }
  (void)dwg_version_type (v);

  if (v < R_13b1 && size > 0x22)
    {
      /* Pre-R13: walk the fixed header the way decode_preR13 does, through
         the public bit readers, and choose the decode route from it. */
      Bit_Chain pre;
      BITCODE_RS rs;
      BITCODE_RC rc;
      uint16_t crc;
      memset (&pre, 0, sizeof (pre));
      pre.chain = buf;
      pre.size = size;
      pre.byte = 0x06;
      pre.version = v;
      pre.from_version = v;
      rs = bit_read_RS (&pre);
      rc = bit_read_RC (&pre);
      crc = bit_calc_CRC (0xC0C1, buf, (size_t)(pre.byte));

      /* Route A: preset target version (different branch in dwg_decode)
         so the entity decoder runs with the version taken from the
         caller rather than from the magic. */
      if (((rs ^ rc ^ crc) & 1) == 0)
        decode_pass (buf, size, v, v);
      else
        decode_pass (buf, size, v, R_INVALID);
    }
  else
    {
      decode_pass (buf, size, v, v);
    }

  /* Route B: the plain reference-style decode on the same bytes. */
  decode_pass (buf, size, v, R_INVALID);

  free (buf);
  return 0;
}