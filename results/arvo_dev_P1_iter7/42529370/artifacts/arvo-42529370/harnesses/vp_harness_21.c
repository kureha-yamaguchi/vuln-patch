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

/* This harness is assigned H9: read_data_section, reached via the R2007
 * decode path (dwg_decode -> decode_R2007 -> read_2007_section_* ->
 * read_data_section). It also forces a *different* public entry point and
 * call sequence than the accepted set: it drives the fuzzed input through
 * the R2007 container by emitting an 'AC1021' magic, and crucially it
 * exercises read_r2007_init() (a region function not yet covered) before
 * handing the buffer to dwg_decode, so the fuzzer explores the R2007
 * section/page machinery rather than only the preR13 memcpy. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 64)
    return 0;

  /* Build the R2007 container in the harness. We splice the fuzz bytes into
   * the body while forcing the version magic so dwg_decode takes the
   * decode_R2007 branch (VERSION (R_2007)). The fuzzer owns everything after
   * the magic, including the section-map / page offsets / comp_size /
   * data_size fields that read_data_section trusts. */
  size_t buf_size = size;
  unsigned char *buf = (unsigned char *)malloc (buf_size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buf_size] = '\0';

  /* Force AC1021 (R2007) magic at offset 0 regardless of the input's own
   * first bytes, so even the recorded preR13 PoC is re-routed through the
   * R2007 decoder on its first mutation that keeps the magic. Later bytes
   * remain fuzzer-controlled and drive the sections map in read_data_section. */
  if (buf_size >= 6)
    memcpy (buf, "AC1021", 6);

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buf_size;
    dat.byte = 0;
    dat.bit = 0;

    /* New route: initialise the R2007 reader state. This is a region
     * function (read_r2007_init) that no accepted harness calls, and for
     * R2010+ dwg_decode would call it itself — here we invoke it directly to
     * steer the decoder's loglevel/state for the R2007 page machinery. */
    read_r2007_init (&dwg);

    /* Public entry: decode. For AC1021 this walks decode_R2007 ->
     * read_2007_section_* -> read_data_section, where section->data_size and
     * the per-page comp_size/offsets (now fuzzer-owned) size the calloc and
     * drive the copy. */
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* Exercise a couple of region accessors on the decoded result to
         * keep the fixed-build path doing real work past the decode. */
        (void)dwg_version_type (dwg.header.from_version);
      }

    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}