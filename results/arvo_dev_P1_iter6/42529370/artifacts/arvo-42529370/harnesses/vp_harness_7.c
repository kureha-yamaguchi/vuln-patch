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
 * H6: read_data_section (src/decode_r2007.c), reached via
 *     dwg_decode -> decode_R2004 / decode_R2007.
 *
 * Root cause under study: size-driven copies trust file-declared sizes
 * without validating against the actual buffer.  decode_preR13_entities
 * (the PoC's AC1006 path) is one instance; read_data_section allocates
 * max_decomp_size from section->data_size and copies decompressed pages
 * into it, guarded only by a loose 790Mb cap -- the same pattern in the
 * r2004/r2007 dialect.
 *
 * This harness opens a NEW ROUTE into the region by building an
 * r2004/r2007 container (AC1018/AC1021/AC1024 magic + r2004 file header
 * scaffold) so dwg_decode takes the decode_R2004 / decode_R2007 branch
 * instead of decode_preR13.  We give the fuzzer the whole input range for
 * the r2004 header / section-locator / section-info fields so it can drive
 * section->data_size and the page sizes.
 *
 * The 'exploration' call it adds that the accepted set does not make:
 *   - read_r2007_init  (uncovered)
 *   - dwg_version_struct / dwg_block_control as post-decode probes
 * and, crucially, it steers dwg_decode down the R2004/R2007 branch via the
 * synthesized AC101x magic, which no accepted harness does (they all hit
 * the AC1006 preR13 path from the PoC).
 */

/* r2007 init is declared in decode.h family via project headers; declare
   the ones we use that may not be in the public dwg.h. */
extern void read_r2007_init (Dwg_Data *restrict dwg);
extern const struct dwg_versions *dwg_version_struct (const Dwg_Version_Type version);

/* The magic strings for the r2004/r2007 dialects. We rotate through them
   based on a carved selector so the fuzzer can reach decode_R2004,
   decode_R2007 and the R2010 (read_r2007_init + decode_R2004) branches. */
static const char *const kMagics[] = {
  "AC1018", /* R_2004  -> decode_R2004 */
  "AC1021", /* R_2007  -> decode_R2007 */
  "AC1024", /* R_2010  -> read_r2007_init + decode_R2004 */
  "AC1027", /* R_2013 */
  "AC1032", /* R_2018 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails out below 58 bytes; keep enough for the scaffold. */
  if (size < 128)
    return 0;

  /* Carve a dialect selector from the first payload byte (after the magic
     region we will overwrite). Give the fuzzer the whole range. */
  uint8_t sel = data[size - 1] % (uint8_t)(sizeof (kMagics) / sizeof (kMagics[0]));

  /* Build an in-memory container: copy the fuzz bytes, then splice the
     fixed r2004/r2007 magic into the first 6 bytes so dwg_decode takes the
     R2004/R2007 branch.  Everything after byte 6 (the r2004 file header,
     the encrypted section locator, section-info, page sizes and
     section->data_size fields) stays fuzzer-owned so it can drive the
     decomp-buffer-vs-copy mismatch in read_data_section.

     We keep the reference harness byte-to-API mapping otherwise: the whole
     buffer is passed as dat.chain with dat.size = size, no length prefix,
     no re-encoding. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Splice the dialect magic. The reference harness requires chain[0]=='A'
     && chain[1]=='C' to enter dwg_decode; our magic satisfies that. */
  memcpy (buf, kMagics[sel], 6);

  Dwg_Data dwg;
  Bit_Chain dat;
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  int error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      /* Exploration: drive post-decode probes through functions no
         accepted harness calls, so on the fixed build the fuzzer keeps
         exploring the r2004/r2007 decode region from here. */
      const struct dwg_versions *v = dwg_version_struct (dwg.header.version);
      if (v)
        {
          /* read_r2007_init is idempotent-ish (sets loglevel); calling it
             on a decoded r2007 dwg exercises an uncovered region fn. */
          read_r2007_init (&dwg);
        }
      (void)dwg_version_type (dwg.header.from_version);
      (void)dwg_block_control (&dwg);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}