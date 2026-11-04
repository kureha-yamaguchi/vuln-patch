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

/* Drive the input through the real public decoder, exactly as the reference
 * harness does for DWG magic ("AC..."), but steer the container into the
 * R2007 (AC1021) dialect so the fuzzer explores decode_R2007 ->
 * read_2007_section_objects -> dwg_decode_add_object -> obj_string_stream,
 * the H8 parallel site. We avoid synthesizing AC1012..AC1018 magics so we
 * do not fall into the unrelated R13-R2000 header-variable over-reads. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 2)
    return 0;

  /* Route selector carved from the first byte of the fuzz input. This lets
   * the fuzzer pick between the anchored pre-R13 path (so the recorded PoC,
   * which starts with "AC1006", flows unchanged into decode_preR13 ->
   * decode_preR13_entities exactly as the reference harness drives it) and
   * the R2007 exploration path that is this harness's new route. */

  /* First, the anchor: if the input already begins with "AC", feed it to
   * dwg_decode verbatim, same mapping as the reference harness. This keeps
   * the recorded PoC valid as a seed. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      /* Guard: steer AWAY from the unrelated R13-R2000 header-variable
       * parser (decode_R13_R2000 -> dwg_decode_header_variables ->
       * bit_read_B / bit_read_BB), which produces a different, build-wide
       * bug. Those are the AC1012..AC1018 magics. We only let through the
       * pre-R13 anchor magics (AC1001..AC1009) and the R2007 magic AC1021,
       * which are the two routes this harness is meant to exercise. */
      if (size >= 6)
        {
          char m[7];
          memcpy (m, data, 6);
          m[6] = '\0';
          /* AC1012=R13, AC1014=R14, AC1015=R2000, AC1018=R2004: skip. */
          if (memcmp (m, "AC1012", 6) == 0 || memcmp (m, "AC1013", 6) == 0
              || memcmp (m, "AC1014", 6) == 0 || memcmp (m, "AC1015", 6) == 0
              || memcmp (m, "AC1018", 6) == 0 || memcmp (m, "AC1024", 6) == 0
              || memcmp (m, "AC1027", 6) == 0 || memcmp (m, "AC1032", 6) == 0)
            {
              return 0; /* don't drive the unrelated stages */
            }
        }

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
      return 0;
    }

  /* New route: construct an AC1021 (R2007) container in-harness and splice
   * the fuzz bytes into the body so the fuzzer starts inside the R2007
   * dialect. This drives decode_R2007 (a region function not yet exercised
   * by the accepted set) and, through it, obj_string_stream. */

  /* We need a reasonably sized buffer; the R2007 decoder reads a fixed
   * header at 0x80 (Reed-Solomon) and a pages map. Give it room and let the
   * fuzzer own the object bitsize / string-stream size words further in. */
  size_t cap = size + 0x400;
  unsigned char *buf = (unsigned char *)calloc (1, cap);
  if (!buf)
    return 0;

  /* Magic: force R2007 so dwg_decode dispatches to decode_R2007. */
  memcpy (buf, "AC1021", 6);
  /* bytes 6..0x7f: keep as whatever the fuzzer supplies (filler / header
   * slack). The real R2007 header lives at 0x80. */

  /* Splice the fuzz input starting after the magic so the fuzzer owns the
   * R2007 header region (0x80), the pages map, the per-object bitsize and
   * the string-stream size words that obj_string_stream trusts. */
  {
    size_t off = 6;
    size_t n = size;
    if (off + n > cap)
      n = cap - off;
    memcpy (buf + off, data + (size >= 6 ? 6 : 0),
            (size >= 6) ? (n > size - 6 ? size - 6 : n) : 0);
    /* Also mirror the leading fuzz bytes into the R2007 header offset 0x80
     * region so mutations reach the structured header directly. */
    if (size > 6 && cap > 0x80)
      {
        size_t hn = size - 6;
        if (0x80 + hn > cap)
          hn = cap - 0x80;
        memcpy (buf + 0x80, data + 6, hn);
      }
  }

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = cap;
    dat.byte = 0;
    dat.bit = 0;

    /* dwg_decode will see AC1021 -> decode_R2007. We do not pre-check any
     * of the fuzzer-owned fields: the point is to let a size/bitsize field
     * violate the obj_string_stream assumption. */
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* Exercise a couple of region accessors on whatever was decoded,
         * so the fixed build keeps running through the new route. */
        Dwg_Object *mo = dwg_model_space_object (&dwg);
        (void)mo;
        dwg_resolve_objectrefs_silent (&dwg);
      }
    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}