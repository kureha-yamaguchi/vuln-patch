#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * Sibling-bug harness (H2): drive GSUB closure through
 * hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure.
 *
 * The recorded PoC is passed to hb_face_create exactly as the reference harness
 * does (blob over (data,size), HB_MEMORY_MODE_READONLY), so the seed stays valid.
 *
 * We then take the SAME parsed face and drive the substitute-closure code path
 * directly (the path that walks SingleSubstFormat coverage via BEInt reads),
 * seeding the glyph set from fuzz-controlled codepoints so libFuzzer can vary
 * which glyphs are "active" during the closure and exercise the malformed
 * coverage iteration.
 */

/* Build a fresh set each time, copying from a seed set. */
static hb_set_t *
make_glyph_set (const hb_set_t *seed)
{
  hb_set_t *s = hb_set_create ();
  hb_set_set (s, seed);
  return s;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a seed glyph set from the tail of the fuzz input (fuzz-controlled,
   * not clamped). These glyph ids become the "active" glyphs that the closure
   * filters coverage against. */
  hb_set_t *seed = hb_set_create ();
  hb_set_add (seed, 0);

  {
    size_t take = size;
    if (take > 64) take = 64;
    const uint8_t *p = data + (size - take);
    for (size_t i = 0; i + 1 < take; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) (p[i] | (p[i + 1] << 8));
      hb_set_add (seed, g);
    }
  }

  /* 1) Drive the whole-table substitute closure (all lookups). This walks
   *    gsub.get_lookup(i).closure() for every lookup, reaching OT::closure
   *    (SingleSubstFormat coverage iteration) via BEInt reads. */
  {
    hb_set_t *glyphs = make_glyph_set (seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* 2) Collect the real lookup indices for GSUB and drive the closure with an
   *    explicit lookup set, exercising the hb_set_next-driven loop. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = make_glyph_set (seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);

    /* 3) Drive per-lookup closure (sibling entry point), one index at a time. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
    {
      hb_set_t *g = make_glyph_set (seed);
      hb_ot_layout_lookup_substitute_closure (face, li, g);
      hb_set_destroy (g);
    }

    hb_set_destroy (lookups);
  }

  /* 4) Also try a small range of raw lookup indices derived from the first
   *    bytes, so we can reach lookups even if collect_lookups prunes them. */
  if (size >= 1)
  {
    unsigned base = data[0];
    for (unsigned k = 0; k < 8; k++)
    {
      hb_set_t *g = make_glyph_set (seed);
      hb_ot_layout_lookup_substitute_closure (face, base + k, g);
      hb_set_destroy (g);
    }
  }

  hb_set_destroy (seed);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}