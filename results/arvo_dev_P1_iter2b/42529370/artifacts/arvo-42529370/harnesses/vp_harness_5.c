#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Pre-scan the raw pre-R13 header with the project's own bit reader, the
   same bytes that decode_preR13 will later consume: magic (TF), the
   section table headers at 0x06.. (RS words), and a CRC check over the
   header region. This exercises bit_read_TF / bit_read_RS / bit_read_RC /
   bit_check_CRC on the fuzzed buffer before the anchored dwg_decode. */
static unsigned
prescan_header (const unsigned char *data, size_t size)
{
  Bit_Chain scan;
  BITCODE_TF magic;
  unsigned acc = 0;
  size_t i;

  memset (&scan, 0, sizeof (scan));
  scan.chain = (unsigned char *)data;
  scan.size = size;
  if (size < 0x40)
    return 0;

  scan.byte = 0;
  scan.bit = 0;
  magic = bit_read_TF (&scan, 6);
  if (magic)
    {
      acc += magic[0];
      free (magic);
    }

  /* header fields: from 0x06 a run of RC/RS words */
  scan.byte = 6;
  scan.bit = 0;
  for (i = 0; i < 7 && scan.byte + 1 < size; i++)
    acc += bit_read_RC (&scan);
  for (i = 0; i < 24 && scan.byte + 2 < size; i++)
    acc += bit_read_RS (&scan);

  /* CRC over header region up to some position (bounded by input) */
  {
    size_t pos = (size > 0x1f0 + 2) ? 0x1f0 : size - 2;
    scan.byte = pos;
    scan.bit = 0;
    if (scan.byte + 2 <= size)
      acc += (unsigned)bit_check_CRC (&scan, 0, 0xC0C1);
  }
  return acc;
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  int err;
  BITCODE_BL nobj1;
  Dwg_Version_Type fv1;
  volatile unsigned sink;

  if (size < 3 || data[0] != 'A' || data[1] != 'C')
    return 0;

  sink = prescan_header (data, size);
  (void)sink;

  /* anchored call: same bytes-to-API mapping as the reference harness */
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));
  err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }
  nobj1 = dwg.num_objects;
  fv1 = dwg.header.from_version;
  dwg_free (&dwg);

  /* determinism oracle: decoding the same buffer twice must agree */
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));
  err = dwg_decode (&dat, &dwg);
  if (err < DWG_ERR_CRITICAL)
    {
      if (dwg.header.from_version != fv1 || dwg.num_objects != nobj1)
        {
          fprintf (stderr,
                   "[oracle:decode-determinism] num_objects %u vs %u, "
                   "version %d vs %d\n",
                   (unsigned)nobj1, (unsigned)dwg.num_objects, (int)fv1,
                   (int)dwg.header.from_version);
          abort ();
        }
    }
  dwg_free (&dwg);
  return 0;
}