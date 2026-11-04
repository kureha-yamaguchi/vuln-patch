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

static uint32_t
rd_le32 (const unsigned char *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void
wr_le32 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Route H5: an R_11 (AC1009) container whose entities_start / entities_end
   header fields (at 0x14 / 0x18) are owned by the fuzzer, so that inside
   decode_preR13_entities the SINCE(R_11) "real_start -= 16" may underflow
   and the UNKNOWN_UNTIL logic sees an out-of-buffer offset. */
static void
run_crafted_r11 (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  unsigned char *buf;
  size_t len;
  uint32_t start, end;
  int err;

  if (size < 8)
    return;
  start = rd_le32 (data);
  end = rd_le32 (data + 4);
  /* mode bit: either use the raw start, or force it into the < 16 window
     that makes real_start underflow (the H5 variant). */
  if (data[size - 1] & 1)
    start &= 0x0f;

  len = size < 0x200 ? 0x200 : size;
  if (len > (1u << 22))
    len = 1u << 22;
  buf = (unsigned char *)calloc (len, 1);
  if (!buf)
    return;
  memcpy (buf, data, size < len ? size : len);
  memcpy (buf, "AC1009", 6);
  wr_le32 (buf + 0x14, start);
  wr_le32 (buf + 0x18, end);

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = len;

  err = dwg_decode (&dat, &dwg);
  if (err < DWG_ERR_CRITICAL)
    {
      /* Drive the parsed state through the model-space lookup that
         decode_preR13_entities relies on. */
      Dwg_Object *ms = dwg_model_space_object (&dwg);
      if (ms && dwg.num_objects && ms->index >= dwg.num_objects)
        {
          fprintf (stderr,
                   "[oracle:ms_index] model space index %u >= num_objects "
                   "%u\n",
                   (unsigned)ms->index, (unsigned)dwg.num_objects);
          abort ();
        }
      if (dwg.num_objects > dwg.num_alloced_objects
          && dwg.num_alloced_objects)
        {
          fprintf (stderr,
                   "[oracle:num_objects] num_objects %u > alloced %u\n",
                   (unsigned)dwg.num_objects,
                   (unsigned)dwg.num_alloced_objects);
          abort ();
        }
    }
  dwg_free (&dwg);
  free (buf);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (!data || size < 8)
    return 0;

  /* 1) new route: crafted R_11 container with fuzzer-owned entity range */
  run_crafted_r11 (data, size);

  /* 2) anchor: same bytes-to-API mapping as the reference harness */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          Dwg_Object *ms = dwg_model_space_object (&dwg);
          (void)ms;
        }
      dwg_free (&dwg);
    }
  return 0;
}