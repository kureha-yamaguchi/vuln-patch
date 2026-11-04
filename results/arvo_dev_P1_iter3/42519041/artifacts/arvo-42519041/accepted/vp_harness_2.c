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

/* Drive the R2004 route into dwg_decode_header_variables (via
   read_2004_section_header) while preserving the reference harness's
   exact byte-to-API mapping so the recorded PoC still triggers.

   The reference harness, when dat.chain[0]=='A' && dat.chain[1]=='C',
   calls dwg_decode(&dat, &dwg) with dat.chain = data, dat.size = size.
   We do the same for the anchor, then additionally retry with the magic
   rewritten to 'AC1018' (R2004), which selects decode_R2004 ->
   read_2004_section_header -> dwg_decode_header_variables. */

static void run_decode (const uint8_t *buf, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      (void)dwg_decode (&dat, &dwg);
    }
  dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 58)      /* dwg_decode rejects < 58 anyway */
    return 0;

  /* --- ANCHOR: exact reference-harness mapping ---------------------- */
  /* Pass (data, size) straight into dwg_decode, same construction the
     reference harness uses. This keeps the recorded PoC valid as a seed
     and reproduces the R13-R2000 crash path when the bytes carry an
     R2000 magic. */
  run_decode (data, size);

  /* --- EXPLORE: force the R2004 route (H2) -------------------------- */
  /* Make a mutable copy and rewrite the 6-byte version magic to 'AC1018'
     (R_2004). decode_R2004 then reaches read_2004_section_header, which
     includes header_variables.spec and drives the same under-checked bit
     readers against a (possibly truncated) section buffer. We do NOT
     clamp any section address/size fields -- they stay fully under fuzzer
     control so a truncated header section can make bit_read_B over-read
     chain[size]. */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        memcpy (copy, data, size);
        /* Only override magic if the input already looks like a DWG, so
           we stay on the dwg_decode path the reference harness uses. */
        if (copy[0] == 'A' && copy[1] == 'C')
          {
            memcpy (copy, "AC1018", 6);
            run_decode (copy, size);
          }
        free (copy);
      }
  }

  /* --- EXPLORE: also try R2007 route around the same site ----------- */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        memcpy (copy, data, size);
        if (copy[0] == 'A' && copy[1] == 'C')
          {
            memcpy (copy, "AC1021", 6);  /* R_2007 */
            run_decode (copy, size);
          }
        free (copy);
      }
  }

  return 0;
}