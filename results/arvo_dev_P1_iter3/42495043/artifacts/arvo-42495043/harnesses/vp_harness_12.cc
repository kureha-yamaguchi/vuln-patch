#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive GSUB closure through the public substitute-closure API
 * (hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure),
 * which walks gsub.get_lookup(i).closure() over SingleSubst/Context subtables
 * with a malformed coverage. This reaches OT::closure and the coverage
 * RangeRecord/glyphArray BEInt reads without the subset planner's extra work.
 */

static hb_set_t *
make_glyph_set (const uint8_t *data, size_t size)
{
  hb_set_t *glyphs = hb_set_create ();
  /* Seed with the reference-harness-style ASCII code points plus some file-driven
     glyph ids so the closure has active glyphs to filter against coverage. */
  static const hb_codepoint_t base[] =
  {
    'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
    '3', '@', '_', '%', '&', ')', '*', '$', '!', 0
  };
  for (unsigned i = 0; i < sizeof (base) / sizeof (base[0]); i++)
    hb_set_add (glyphs, base[i]);

  /* Carve additional glyph ids from the tail of the fuzz input, giving
     libFuzzer control over which glyphs are active during coverage walks. */
  size_t n = size / 2;
  if (n > 64) n = 64;
  for (size_t i = 0; i < n; i++)
  {
    hb_codepoint_t g = (hb_codepoint_t) data[2 * i] | ((hb_codepoint_t) data[2 * i + 1] << 8);
    hb_set_add (glyphs, g);
  }
  return glyphs;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Route 1: whole-table substitute closure (lookups == nullptr path),
     which iterates every GSUB lookup's closure over its coverage. */
  {
    hb_set_t *glyphs = make_glyph_set (data, size);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route 2: collect the real GSUB lookup indices and drive the
     lookups-set path of the same API. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    hb_set_t *glyphs = make_glyph_set (data, size);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Route 3: per-lookup closure entry point. Carve a file-controlled
     lookup index so the fuzzer can steer which subtable's coverage is
     walked; do NOT clamp it to a "safe" range. */
  if (size >= 4)
  {
    unsigned lookup_index = (unsigned) data[0] | ((unsigned) data[1] << 8);

    hb_set_t *glyphs = make_glyph_set (data, size);
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}