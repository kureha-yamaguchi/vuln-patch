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

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *copy;
  char magic[8];
  Dwg_Version_Type ver;
  int error;

  if (size < 58 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* Exact-size heap copy: same bytes, same (chain,size) mapping as the
     reference harness, but any read past `size` hits a redzone. */
  copy = (unsigned char *)malloc (size);
  if (!copy)
    return 0;
  memcpy (copy, data, size);

  /* New route 1: version detection through the public helper, done the same
     way dwg_decode does it. */
  memset (magic, 0, sizeof (magic));
  strncpy (magic, (const char *)copy, 6);
  if (memcmp (copy, "AC103-4", 7) == 0)
    {
      magic[6] = '4';
      magic[7] = '\0';
    }
  else
    magic[6] = '\0';
  ver = dwg_version_hdr_type (magic);
  if (!ver)
    {
      free (copy);
      return 0;
    }
  (void)dwg_version_type (ver);

  /* New route 2: header CRC over the leading region as decode_preR13 would
     compute it (from 0 up to the post-header position, bounded by size). */
  {
    size_t crc_len = size < 0x1f0 ? size : 0x1f0;
    volatile uint16_t crc = bit_calc_CRC (0xC0C1, copy, crc_len);
    (void)crc;
  }

  /* Anchored call: decode the exact bytes. */
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = copy;
  dat.size = size;
  error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      Dwg_Object *ms;
      Dwg_Object_BLOCK_CONTROL *bc;

      /* Oracle: the decoded from_version must match the header magic. */
      if (dwg.header.from_version != ver)
        {
          fprintf (stderr,
                   "[oracle:from_version] decoded %d != magic-derived %d\n",
                   (int)dwg.header.from_version, (int)ver);
          abort ();
        }

      /* Post-decode exploration of the region's helpers. */
      ms = dwg_model_space_object (&dwg);
      if (ms && dwg.object)
        {
          if (ms >= dwg.object
              && (size_t)(ms - dwg.object) >= (size_t)dwg.num_objects)
            {
              fprintf (stderr,
                       "[oracle:ms_index] model space object outside "
                       "object array (%ld >= %u)\n",
                       (long)(ms - dwg.object), (unsigned)dwg.num_objects);
              abort ();
            }
        }
      bc = dwg_block_control (&dwg);
      (void)bc;
      (void)dwg_next_handle (&dwg);
      (void)dwg_get_first_object (&dwg, DWG_TYPE_BLOCK_HEADER);
    }

  dwg_free (&dwg);
  free (copy);
  return 0;
}