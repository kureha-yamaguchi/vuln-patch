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

/* H9: obj_string_stream in src/decode_r2007.c
 *
 * Root cause (shared with the PoC's decode_preR13_entities memcpy): the
 * r2007/r2010 decoders trust file-declared size/bitsize fields to position
 * within a buffer. obj_string_stream computes str->size and start position
 * from obj->bitsize with only a partial overflow guard.
 *
 * Route opened here that no accepted harness takes: we build an AC1021
 * (R2007) container so dwg_decode dispatches into decode_R2007 (version
 * branch), rather than the preR13/AC1006 path all prior harnesses anchor on.
 * The fuzz bytes own the r2007 section/object body so bitsize fields reach
 * obj_string_stream through the real public API.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough bytes for dwg_decode's minimum (dat->size < 58 => reject). */
  if (size < 64)
    return 0;

  /* Build an in-memory container: fixed AC1021 (R2007) magic at the head so
   * dwg_version_hdr_type -> R_2007 and dwg_decode takes the decode_R2007
   * branch. Everything after the magic region is fuzzer-owned so the r2007
   * system/data-section and per-object bitsize fields are controlled. */
  size_t total = size + 16;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;
  memset (buf, 0, total + 1);

  /* AC1021 == R_2007. Keep the magic fixed so we land in decode_R2007. */
  memcpy (buf, "AC1021", 6);
  /* bytes 6..11: the usual 5 spaces + maintenance release marker area; leave
   * as fuzzer bytes where possible, but keep the first body region driven by
   * the input so the fuzzer can shape the r2007 header fields. */
  {
    /* splice the caller bytes in right after a short fixed prefix so the
     * PoC-style leading bytes still influence the parse, but the version
     * code stays R2007. */
    size_t off = 6;
    size_t ncopy = total - off;
    if (ncopy > size)
      ncopy = size;
    memcpy (buf + off, data, ncopy);
  }
  buf[total] = '\0';

  /* Drive the real public API: dwg_decode dispatches to decode_R2007, which
   * decodes the section map and objects, invoking obj_string_stream with the
   * fuzzer-owned bitsize. We do NOT clamp bitsize anywhere. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;
    dat.opts = 0;

    /* Public entry point; new route via the R2007 version branch. */
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* If decode succeeded far enough to populate objects, also exercise
         * the version-type accessor (not yet covered) as a cheap extra probe
         * on the resolved version, then let the library own its memory. */
        (void)dwg_version_type (dwg.header.from_version);
      }
    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}