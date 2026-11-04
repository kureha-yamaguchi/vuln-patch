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
 *     dwg_decode -> decode_R2004 / decode_R2007 -> read_data_section.
 *
 * Root cause under test (shared with the AC1006 preR13 crash): a file-declared
 * size is trusted to bound a copy into a freshly allocated buffer. In
 * read_data_section, section->data_size drives max_decomp_size (the calloc
 * size), and the decompressor then copies page bytes into that buffer with the
 * only guard being a loose 790Mb cap -- the same "trust the declared size"
 * assumption that overflows the preR13 entity memcpy.
 *
 * We open the R2004/R2007 route (a dialect NOT exercised by the preR13
 * harnesses): we build an AC1018/AC1021/AC1024 container header and splice the
 * fuzz bytes into the r2004 file-header / section-locator region so the r2004
 * decoder parses a section map and reaches read_data_section. The fuzzer owns
 * the size fields that drive the decompression buffer vs copy mismatch.
 *
 * We still call the real public API only (dwg_decode), never re-implement it.
 * The PoC's bytes-to-API mapping is preserved: (data, size) is handed to the
 * library as the in-memory DWG chain, exactly as the reference harness does.
 */

/* Candidate R2004-family magics; byte[11] of the input selects which. */
static const char *const r2004_magics[] = {
  "AC1018", /* R_2004 -> decode_R2004 */
  "AC1021", /* R_2007 -> decode_R2007 */
  "AC1024", /* R_2010 -> read_r2007_init + decode_R2004 */
  "AC1027", /* R_2013 */
  "AC1032", /* R_2018 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_R2004 and friends need a reasonably sized buffer to parse the
     file header + section locator. Keep a sane minimum so we don't waste
     executions on trivially-rejected tiny inputs. */
  if (size < 128)
    return 0;

  /* Build an in-memory DWG container. We force an R2004-family magic so the
     decoder takes the decode_R2004 / decode_R2007 branch (reaching
     read_data_section), then splice the fuzz bytes behind the magic so the
     fuzzer controls the r2004 file header, section locator and the
     section->data_size / page-size fields that drive the decomp buffer. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Select which R2004-family dialect to drive. The selector byte lives past
     the 6-byte magic so the magic itself stays fixed; the fuzzer mutates
     everything else freely, including the section sizes. */
  unsigned sel = (unsigned)data[6] % (sizeof (r2004_magics) / sizeof (r2004_magics[0]));
  memcpy (buf, r2004_magics[sel], 6);

  /* dwg_decode dispatches on dat->chain[0]=='A' && [1]=='C' then reads the
     6-char version code -- which we have just set. Everything after byte 6 is
     the fuzzer-owned r2004 scaffold. */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  int error = dwg_decode (&dat, &dwg);

  /* On the fixed build this returns cleanly (or an error code) for most
     inputs; drive a little further so the harness does real work past the
     decode anchor when no crash occurs. */
  if (error < DWG_ERR_CRITICAL)
    {
      /* Touch public accessors over the decoded doc so a corrupted
         section-map / object vector is exercised on the read side too. */
      (void)dwg_model_space_object (&dwg);
      (void)dwg_block_control (&dwg);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}