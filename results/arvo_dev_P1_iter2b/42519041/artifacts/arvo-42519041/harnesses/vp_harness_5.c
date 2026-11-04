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

/* Independent pre-scan of the R13-R2000 file header / section locator,
 * using bit-chain primitives the decoder itself relies on, then checking
 * the header CRC with bit_check_CRC. All reads are bounded by size, so
 * this never reads past the input itself. */
static void
prescan_r13_header (const unsigned char *data, size_t size)
{
  Bit_Chain pre;
  BITCODE_RC magic[8];
  Dwg_Version_Type ver;
  BITCODE_RL numsections, j;
  unsigned long need;
  const char *vname;

  if (size < 0x19 + 2)
    return;
  memset (&pre, 0, sizeof (pre));
  pre.chain = (unsigned char *)data;
  pre.size = size;
  bit_reset_chain (&pre);

  memset (magic, 0, sizeof (magic));
  bit_read_fixed (&pre, magic, 6);
  magic[6] = '\0';
  ver = dwg_version_hdr_type ((const char *)magic);
  if (!ver)
    return;
  vname = dwg_version_type (ver);
  (void)vname;
  if (ver < R_13 || ver > R_2000)
    return;

  /* section locator records at 0x15 */
  bit_reset_chain (&pre);
  bit_advance_position (&pre, 0x15 * 8);
  numsections = bit_read_RL (&pre);
  if (!numsections)
    numsections = 6;
  if (numsections < 3 || numsections > 10)
    return;
  need = 0x19 + 9UL * numsections + 2;
  if (need > size)
    return;
  for (j = 0; j < numsections; j++)
    {
      BITCODE_RC number = bit_read_RC (&pre);
      BITCODE_RL address = bit_read_RL (&pre);
      BITCODE_RL ssize = bit_read_RL (&pre);
      (void)number;
      if ((unsigned long)address + ssize > size)
        return;
    }
  /* header CRC from 0 to here, seed 0xC0C1 */
  (void)bit_check_CRC (&pre, 0, 0xC0C1);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  int err1;

  if (size <= 2 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* New route: independent header/locator scan + CRC check first. */
  prescan_r13_header (data, size);

  memset (&dat, 0, sizeof (dat));
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  err1 = dwg_decode (&dat, &dwg);
  if (err1 >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* Determinism oracle: decoding the identical bytes (exact-size heap copy)
   * again must give the same error class and object count. */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    Dwg_Data dwg2;
    Bit_Chain dat2;
    int err2;
    if (copy)
      {
        memcpy (copy, data, size);
        memset (&dat2, 0, sizeof (dat2));
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = copy;
        dat2.size = size;
        err2 = dwg_decode (&dat2, &dwg2);
        if (err2 != err1 || dwg2.num_objects != dwg.num_objects)
          {
            fprintf (stderr,
                     "[oracle:decode-determinism] err %d vs %d, objs %u vs %u\n",
                     err1, err2, (unsigned)dwg.num_objects,
                     (unsigned)dwg2.num_objects);
            abort ();
          }
        dwg_free (&dwg2);
        free (copy);
      }
  }

  dwg_free (&dwg);
  return 0;
}