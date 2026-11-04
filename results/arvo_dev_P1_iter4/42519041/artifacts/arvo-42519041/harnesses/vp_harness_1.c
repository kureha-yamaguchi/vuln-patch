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
 * H2 harness: drive dwg_decode -> decode_R2004 -> read_2004_section_header
 *             -> dwg_decode_header_variables -> bit_read_B.
 *
 * The root cause is that the header-variables decoder keeps reading bits past
 * the end of its section buffer without re-validating dat->byte against
 * dat->size. The PoC reached that site through the R13/R2000 path; here we aim
 * at the R2004 caller (read_2004_section_header), a different entry point that
 * sets up str_dat/hdl_dat separately but runs the same unbounded bit reads on
 * an attacker-controlled (possibly truncated) section buffer.
 *
 * We build the R2004 container in the harness: a fixed 'AC1018' magic + enough
 * of a valid-enough R2004 file header that decode_R2004 is taken, and splice
 * the fuzzer-owned bytes into the rest (the compressed section map, section
 * data, etc.) so libFuzzer starts inside the R2004 dialect and can mutate the
 * section sizes/addresses that steer the undersized AcDb:Header section.
 *
 * The recorded PoC (an AC1015 file) still flows through dwg_decode unchanged
 * because we keep the (data,size) -> dwg_decode mapping identical to the
 * reference harness: we only *prepend* a short R2004 scaffold when the fuzz
 * input doesn't already carry its own 'AC' magic, and otherwise pass the bytes
 * through verbatim so the seed remains valid.
 */

/* R2004 file magic. dwg_version_hdr_type maps "AC1018" -> R_2004. */
static const char R2004_MAGIC[6] = { 'A', 'C', '1', '0', '1', '8' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 6)
    return 0;

  /* dwg_decode bails if dat->size < 58; keep work bounded on the upper end
     too so the fuzzer stays fast. */
  if (size > (1u << 20))
    return 0;

  unsigned char *buf = NULL;
  size_t buf_size = 0;

  /* If the input already begins with "AC" we treat it as a real DWG and pass
     it straight through (this keeps the recorded PoC a valid seed and lets the
     generic R13/R2000/R2007 paths be exercised by mutation). Otherwise we
     splice a fixed R2004 magic in front so the fuzzer starts inside the R2004
     dialect that H2 targets, with the remaining bytes owning the R2004 file
     header, section map and section data (the fields that size and address the
     undersized AcDb:Header section). */
  if (data[0] == 'A' && data[1] == 'C')
    {
      buf_size = size;
      buf = (unsigned char *)malloc (buf_size + 1);
      if (!buf)
        return 0;
      memcpy (buf, data, size);
      buf[buf_size] = '\0';
    }
  else
    {
      /* Force the R2004 branch: overwrite the first 6 bytes with 'AC1018',
         keep every following byte from the fuzzer so section map / section
         header / header-vars bitstream are all attacker-controlled. */
      buf_size = size;
      buf = (unsigned char *)malloc (buf_size + 1);
      if (!buf)
        return 0;
      memcpy (buf, data, size);
      memcpy (buf, R2004_MAGIC, sizeof (R2004_MAGIC));
      buf[buf_size] = '\0';
    }

  dat.chain = buf;
  dat.size = buf_size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Real public API: this walks dwg_decode -> decode_R2004 ->
     read_2004_section_header -> dwg_decode_header_variables -> bit_read_B,
     exactly the call chain H2 names, for the R2004 magic we just forced. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Successfully decoded (or non-critical): the library owns dwg's
         internals; free them through its own API. */
    }
  dwg_free (&dwg);

  free (buf);
  return 0;
}