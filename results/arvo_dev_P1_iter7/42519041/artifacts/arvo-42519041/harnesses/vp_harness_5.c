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
 * H2 harness: drive dwg_decode along the R13-R2000 / R2007 header-variable
 * decode path into bit_read_B's end-of-buffer overread.
 *
 * Anchor: keep the reference harness's exact byte->API mapping: the raw
 * (data,size) buffer becomes the Bit_Chain and is passed directly to
 * dwg_decode when the magic starts with "AC". This preserves the PoC seed.
 *
 * Explore: the PoC is AC1015 (R2000). We additionally rewrite the version
 * magic of a COPY of the input to the R2007 dialect ("AC1021") so the
 * fuzzer, as it mutates the PoC, also starts inside the R2007 header-vars
 * decode (decode_R2007 -> read_r2007_meta_data -> read_2007_section_header
 * -> dwg_decode_header_variables -> bit_read_B). We leave all size/address
 * fields owned by the fuzzer (no clamping).
 *
 * We explicitly steer AWAY from the pre-R13 free path: any input whose magic
 * decodes to a pre-R13 version is dropped before dwg_decode, so the unrelated
 * dwg_free_preR13_header_vars double-free is never driven.
 */

static int is_preR13_magic (const unsigned char *m)
{
  /* pre-R13 header version codes used by libredwg: AC1.*, AC2.10, MC0.0,
     "AC100x" below AC1012. Reject anything that is not one of the R13+
     dialects we care about. */
  char magic[8];
  memcpy (magic, m, 6);
  magic[6] = '\0';
  /* R13+ magics handled by decode_R13_R2000 / R2004 / R2007 / R2010+ */
  if (memcmp (magic, "AC1012", 6) == 0) return 0; /* R13 */
  if (memcmp (magic, "AC1014", 6) == 0) return 0; /* R14 */
  if (memcmp (magic, "AC1015", 6) == 0) return 0; /* R2000 */
  if (memcmp (magic, "AC1018", 6) == 0) return 0; /* R2004 */
  if (memcmp (magic, "AC1021", 6) == 0) return 0; /* R2007 */
  if (memcmp (magic, "AC1024", 6) == 0) return 0; /* R2010 */
  if (memcmp (magic, "AC1027", 6) == 0) return 0; /* R2013 */
  if (memcmp (magic, "AC1032", 6) == 0) return 0; /* R2018 */
  /* everything else: treat as pre-R13 / unsupported, reject */
  return 1;
}

static void run_decode (const unsigned char *buf, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* exact reference mapping: raw buffer straight into dwg_decode */
  (void)dwg_decode (&dat, &dwg);

  /* The library owns everything it allocated into dwg; free it once.
     We never drive pre-R13 (filtered above) so the R11 teardown
     double-free path is not reached. */
  dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;
  /* must look like a DWG to the reference harness detector */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* ---- Anchor: feed the PoC bytes exactly as the reference harness does,
     but only for R13+ dialects, to avoid the unrelated pre-R13 teardown
     double-free. ---- */
  if (!is_preR13_magic (data))
    run_decode (data, size);

  /* ---- Explore: produce an R2007 (AC1021) variant of the same input so the
     fuzzer starts inside read_2007_section_header's header-var decode.
     We only change the 6-byte version magic; all section map / size / address
     fields remain fuzzer-controlled (no clamping). ---- */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        memcpy (copy, data, size);
        /* splice fixed R2007 magic */
        copy[0] = 'A';
        copy[1] = 'C';
        copy[2] = '1';
        copy[3] = '0';
        copy[4] = '2';
        copy[5] = '1';
        run_decode (copy, size);
        free (copy);
      }
  }

  return 0;
}