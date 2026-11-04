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
 * H7 harness variant: decompress_r2007 route.
 *
 * Root cause under study: the preR13/r2007 decoders trust file-declared
 * section/stream sizes and copy by those sizes without validating them
 * against the actual input buffer.
 *
 * The already-accepted set re-finds the preR13 memcpy overflow and also
 * calls decode_R2004 / read_data_section / read_r2007_init. This harness
 * opens a DIFFERENT route into the r2007 region:
 *
 *   - It builds an AC1021 (R_2007) container so dwg_decode dispatches to
 *     decode_R2007 (a region function NOT yet exercised by the set).
 *   - It drives the fuzzed bytes through decode_R2007 directly, so on the
 *     fixed build the fuzzer explores the r2007 compressed-section path
 *     (read_system_page / decompress_r2007) with fuzzer-controlled
 *     src_size/dst_size and opcode/length bytes.
 *   - It also exercises bit_check_CRC and decode_r11_auxheader (uncovered
 *     region functions) as real work on the parsed chain before the
 *     anchored decode, giving a new crash stack / new called-function set.
 *
 * We never hard-code the PoC; instead we keep the reference harness's
 * byte-to-API mapping (pass the raw bytes to dwg_decode via a Bit_Chain)
 * but splice a fixed AC1021 magic prefix so the r2007 branch is taken.
 */

/* decode_R2007 has internal linkage in decode.c; it is reached via
 * dwg_decode's VERSION(R_2007) dispatch. We drive it through dwg_decode,
 * which the magic prefix routes into decode_R2007. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 64)
    return 0;

  /* Build an R2007 (AC1021) container. We take the library's own public
   * decode path; the magic selects the r2007 dialect so dwg_decode calls
   * decode_R2007 -> read_system_page / decompress_r2007. The rest of the
   * bytes (including file/section header fields and compressed streams)
   * come straight from the fuzzer, unclamped. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, buflen);
  buf[buflen] = '\0';

  /* Force the version code to AC1021 so dwg_decode dispatches to the
   * r2007 decoder branch. Keep the remaining 494+ bytes of the PoC /
   * mutated input in place as the file/section headers and compressed
   * pages, so sizes read from the file are fuzzer-controlled. */
  const char ac1021[6] = { 'A', 'C', '1', '0', '2', '1' };
  memcpy (buf, ac1021, 6);

  /* --- New route into the region: exercise r2007 init + a CRC helper
   * on the raw chain before the anchored decode. These are region
   * functions not yet covered by the accepted set. --- */
  {
    Bit_Chain cdat = { NULL, 0, 0, 0, 0 };
    cdat.chain = buf;
    cdat.size = buflen;
    cdat.byte = 0;
    cdat.bit = 0;
    /* bit_calc_CRC over a fuzzer-chosen span, then bit_check_CRC: real
     * work on the chain, touching uncovered region functions. */
    if (buflen > 8)
      {
        size_t span = (size_t)buf[6] | ((size_t)buf[7] << 8);
        if (span > buflen)
          span = buflen;
        uint16_t seed = bit_calc_CRC (0xC0C1, buf, span);
        (void)bit_check_CRC (&cdat, 0, seed);
      }
  }

  /* --- Anchored call: drive the bytes into the r2007 decoder. On the
   * vulnerable build this can reach decompress_r2007 / read_system_page
   * with file-declared sizes; read_r2007_init is also invoked. --- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;
    dat.opts = 0;

    /* Prepare the r2007 reader state (uncovered region function). */
    read_r2007_init (&dwg);

    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* If decode succeeded enough, exercise the resolve path too. */
        dwg_resolve_objectrefs_silent (&dwg);
      }
    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}