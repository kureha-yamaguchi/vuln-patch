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

/* decode.h declares these region helpers (seen in root_cause_reachable):
   int decode_r11_auxheader (Bit_Chain *restrict dat, Dwg_Data *restrict dwg);
   int decode_preR13_entities (...);  (not called here)
   If decode.h does not expose decode_r11_auxheader, declare it ourselves;
   it has external linkage in src/decode.c. */
extern int decode_r11_auxheader (Bit_Chain *restrict dat,
                                 Dwg_Data *restrict dwg);

/* Accept ONLY pre-R13 magic strings, so mutations cannot fall through to the
   R13-R2000 header-variable parser (bit_read_B / bit_read_BB over-reads that
   are unrelated to this set's root cause). These are the pre-R13 codes. */
static int
is_preR13_magic (const unsigned char *p, size_t n)
{
  static const char *const ok[] = {
    "AC1.2", "AC1.3", "AC1.40", "AC1.50", "AC2.10",
    "AC1001", "AC1002", "AC1003", "AC1004", "AC1006", "AC1009",
    "MC0.0", NULL
  };
  int i;
  if (n < 6)
    return 0;
  for (i = 0; ok[i]; i++)
    {
      size_t l = strlen (ok[i]);
      if (n >= l && memcmp (p, ok[i], l) == 0)
        return 1;
    }
  return 0;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode itself bails if size < 58; decode_preR13 needs >= 0x1f0. */
  if (size < 0x1f0)
    return 0;

  /* Keep the reference harness's gate shape for the anchored call, but
     narrow it so ONLY genuine pre-R13 containers proceed. Mutations that
     drift to AC1012..AC1021 (R13-R2000 / R2007) are dropped before they can
     reach the unrelated bit_read_B/BB header-variable over-reads. */
  if (!(size > 2 && data[0] == 'A' && data[1] == 'C'))
    return 0;
  if (!is_preR13_magic (data, size))
    return 0;

  /* ---- NEW ROUTE -------------------------------------------------------
     Before the anchored full decode, drive the SAME input bytes through
     decode_r11_auxheader, a region function in src/decode.c that no accepted
     harness exercises. It is an R11-dialect auxiliary-header parser that, like
     decode_preR13_entities, trusts size/offset fields taken from the file
     header and copies/positions within dat->chain. Running it first opens a
     distinct route into the pre-R13 region and lets the fuzzer explore it on
     the fixed build (where the anchored crash is gone).
     We give it a minimally-initialised Dwg_Data so it can set header fields;
     we do NOT free anything the library may still own beyond our own dwg. */
  {
    Dwg_Data aux;
    Bit_Chain adat = { NULL, 0, 0, 0, 0 };
    memset (&aux, 0, sizeof (aux));
    adat.chain = (unsigned char *)data;
    adat.size = size;
    adat.from_version = dwg_version_hdr_type ("AC1009"); /* R11 dialect */
    adat.version = adat.from_version;
    aux.header.from_version = adat.from_version;
    aux.header.version = adat.version;
    /* Position the reader where the aux header would begin in R11 files and
       let the function read its own file-trusted sizes from there. */
    adat.byte = 0;
    adat.bit = 0;
    (void)decode_r11_auxheader (&adat, &aux);
    /* decode_r11_auxheader may have allocated into aux via bit_read_TF etc.;
       release only what we own. */
    dwg_free (&aux);
  }

  /* ---- ANCHOR ----------------------------------------------------------
     Reproduce the PoC's own path exactly as the reference harness does:
     raw (data,size) handed to dwg_decode, which dispatches to decode_preR13
     -> decode_preR13_entities for the AC1006 PoC. Same byte-to-API mapping,
     no prefix consumed, no re-encoding. */
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  dwg_free (&dwg);
  return 0;
}