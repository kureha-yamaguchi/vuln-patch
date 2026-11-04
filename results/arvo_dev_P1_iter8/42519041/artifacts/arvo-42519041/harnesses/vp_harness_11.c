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
 * H5: drive dwg_decode toward the R2007 section/page encoding path,
 * where read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 * can over-read a decoded section shorter than the header_variables.spec
 * field list.  The reference harness feeds the raw (data, size) to dwg_decode
 * when the first two bytes are 'A','C'.  We keep that exact mapping for the
 * anchored PoC, and additionally splice an R2007 version magic (AC1021) over
 * a copy of the fuzz bytes so mutations start inside the R2007 dialect.
 */

static int init_done = 0;

static void run_decode (const uint8_t *buf, size_t n)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (n < 58)
    return;
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = n;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }

  /* Exercise a public entry point not used by earlier harnesses: walk the
     decoded object list via dwg_next_object, driving the parsed state deeper. */
  {
    Dwg_Object *obj = dwg_get_first_object (&dwg, DWG_TYPE_UNUSED);
    long count = 0;
    while (obj && count < 100000)
      {
        obj = dwg_next_object (obj);
        count++;
      }
  }

  dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (!init_done)
    {
      init_done = 1;
    }

  if (size < 58)
    return 0;

  /* 1) ANCHOR: feed the PoC bytes to the API exactly as the reference harness
     does.  On the vulnerable build this reproduces the recorded R13-R2000
     over-read when the seed is the PoC. */
  run_decode (data, size);

  /* 2) EXPLORE the R2007 sibling route (H5).  Build a copy whose version
     magic forces the R2007 branch in dwg_decode (-> decode_R2007 ->
     read_2007_section_header -> dwg_decode_header_variables -> bit_read_B),
     while leaving the rest of the container owned by the fuzzer so mutations
     can shape the pages/sections map and an undersized Header section. */
  {
    size_t n = size;
    uint8_t *copy = (uint8_t *)malloc (n + 1);
    if (!copy)
      return 0;
    memcpy (copy, data, n);
    copy[n] = '\0';

    /* AC1021 == R2007 */
    copy[0] = 'A';
    copy[1] = 'C';
    copy[2] = '1';
    copy[3] = '0';
    copy[4] = '2';
    copy[5] = '1';

    run_decode (copy, n);

    free (copy);
  }

  return 0;
}