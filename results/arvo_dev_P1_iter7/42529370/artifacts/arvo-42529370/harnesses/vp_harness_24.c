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
 * H9: read_data_section (R2007 / AC1021).
 *
 * Root cause under study: pre-R13 / R2007 decoders copy a file-controlled
 * length (section->data_size, per-page comp/uncomp sizes) into / out of a
 * buffer sized from another file-controlled field, without clamping to
 * dat->size.  decode_preR13_entities does the memcpy that the PoC hit;
 * read_data_section is the parallel site on the R2007 path (calloc of
 * data_size, then copies page data with per-page sizes taken from the file).
 *
 * Route opened here that no accepted harness walks:
 *   dwg_decode -> decode_R2007 -> read_2007_section_* -> read_data_section
 *
 * We build an "AC1021" container in the harness so the top-level dispatcher
 * takes the VERSION (R_2007) branch (decode_R2007) instead of the pre-R13
 * path or the R13-R2000 path (decode_R13_R2000 / bit_read_BB), and splice
 * the fuzz bytes into the R2007 header / section-map region so the fuzzer
 * owns the page offsets, comp_size and data_size.
 *
 * The recorded PoC (begins "AC1006") still reaches its own anchor site
 * unchanged: when the input already carries a real "AC10xx" magic we pass
 * (data,size) straight to dwg_decode exactly as the reference harness does.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 2)
    return 0;

  /* ---- Anchor: preserve the reference harness byte-to-API mapping. ----
     If the input already looks like a DWG magic ("AC..") feed it straight
     through, exactly like examples/llvmfuzz.c.  This keeps the recorded
     AC1006 PoC a valid seed and lets its mutations explore the pre-R13
     region (decode_preR13_entities) and the R2007 region alike. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      dat.opts = 0;

      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* exercise a couple of post-decode queries (cheap, owned by dwg) */
          (void)dwg_model_space_object (&dwg);
          (void)dwg_block_control (&dwg);
        }
      dwg_free (&dwg);
      return 0;
    }

  /* ---- Exploration: build an AC1021 (R2007) container around the fuzz
     bytes so decode_R2007 / read_data_section see file-controlled sizes. ----

     dwg_decode needs at least 58 bytes and a recognised magic.  We force
     the R2007 magic so the dispatcher takes the VERSION (R_2007) branch
     (never decode_preR13 nor decode_R13_R2000), then let the fuzzer own
     the rest of the buffer, which is where the R2007 file header, the
     system/data page sizes and the sections-map (data_size, comp_size,
     page offsets) are parsed from. */

  /* Give decode_R2007 room to walk: a reasonably large synthetic file whose
     body is entirely fuzzer-controlled. */
  size_t body = size;
  size_t total = 128 + body;
  if (total < 1152)              /* comfortably over the 58-byte minimum and
                                    the various R2007 header reads */
    total = 1152;

  unsigned char *buf = (unsigned char *)malloc (total);
  if (!buf)
    return 0;
  memset (buf, 0, total);

  /* Fixed R2007 magic so dwg_version_hdr_type -> R_2007. */
  memcpy (buf, "AC1021", 6);
  buf[6] = '\0';

  /* Splice the fuzz bytes into the region after the magic: this covers the
     R2007 file header, page map and section map, i.e. the fields that
     read_system_page / read_data_section trust (data_size, comp_size,
     uncomp_size, page offsets).  Give libFuzzer the whole range unclamped. */
  {
    size_t off = 8;             /* leave magic + a couple bytes intact */
    size_t n = body;
    if (off + n > total)
      n = total - off;
    if (n)
      memcpy (buf + off, data, n);
    /* Re-stamp the magic in case the splice overwrote it (off > 6, so it
       won't, but keep it robust). */
    memcpy (buf, "AC1021", 6);
    buf[6] = '\0';
  }

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;
    dat.opts = 0;

    /* Drives dwg_decode -> decode_R2007 -> read_2007_section_* ->
       read_data_section with fuzzer-owned section/page sizes. */
    (void)dwg_decode (&dat, &dwg);
    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}