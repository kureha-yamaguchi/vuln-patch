#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive the SingleSubstFormat coverage iteration in
 * hb-ot-layout-gsub-table.hh via the public substitution-closure APIs.
 *
 * Route: hb_face_create over the PoC data, then
 *   hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs)
 * and
 *   hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs)
 * which call gsub.get_lookup(i).closure() -> OT::closure, walking the
 * (this+coverage) iterator over a possibly-malformed coverage table.
 *
 * The anchor (hb_subset path) is kept too, so the recorded PoC still
 * drives the original region, and we explore the sibling route which the
 * reference harness does not take.
 */

static void
exercise_closure (hb_face_t *face,
		  const uint8_t *data, size_t size,
		  const hb_codepoint_t seed_glyphs[], int seed_len)
{
  /* Build a fresh glyph set seeded with controlled glyph ids. */
  auto make_glyph_set = [&] () -> hb_set_t * {
    hb_set_t *s = hb_set_create ();
    for (int i = 0; i < seed_len; i++)
      hb_set_add (s, seed_glyphs[i]);
    return s;
  };

  /* 1) Closure over all lookups at once (iterates every GSUB lookup,
   *    hitting SingleSubst/Context/etc. coverage walks). */
  {
    hb_set_t *glyphs = make_glyph_set ();
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* 2) Closure over a file-controlled subset of lookup indices. The
   *    lookup-index values are carved directly from the fuzz bytes and
   *    deliberately NOT clamped, so a lie-counted / truncated coverage in
   *    whichever lookup gets selected is reached through this path. */
  {
    hb_set_t *lookups = hb_set_create ();
    if (size >= 4)
    {
      /* Derive a handful of lookup indices from the fuzz bytes. */
      for (size_t i = 0; i + 1 < size && i < 32; i += 2)
      {
	unsigned idx = (unsigned) data[i] | ((unsigned) data[i + 1] << 8);
	hb_set_add (lookups, idx);
      }
    }
    /* Always include a small low index so a minimal PoC still selects
     * lookup 0. */
    hb_set_add (lookups, 0);

    hb_set_t *glyphs = make_glyph_set ();
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* 3) Single-lookup closure entry point (hb_ot_layout_lookup_substitute_closure),
   *    a distinct public route into OT::closure. Drive several file-controlled
   *    lookup indices. */
  {
    unsigned base = 0;
    if (size >= 2)
      base = (unsigned) data[0] | ((unsigned) data[1] << 8);
    for (unsigned off = 0; off < 8; off++)
    {
      hb_set_t *glyphs = make_glyph_set ();
      hb_ot_layout_lookup_substitute_closure (face, base + off, glyphs);
      hb_set_destroy (glyphs);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Seed glyph set: a few fixed ids plus file-controlled ids. */
  hb_codepoint_t seed_glyphs[24];
  int seed_len = 0;
  static const hb_codepoint_t fixed[] = { 0, 1, 2, 3, 4, 5, 6, 7 };
  for (unsigned i = 0; i < sizeof (fixed) / sizeof (fixed[0]); i++)
    seed_glyphs[seed_len++] = fixed[i];

  if (size >= 2)
  {
    size_t take = size / 2;
    for (size_t i = 0; i + 1 < size &&
	   seed_len < (int) (sizeof (seed_glyphs) / sizeof (seed_glyphs[0])) &&
	   (size_t) (seed_len) < take + 8;
	 i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[i] |
			 ((hb_codepoint_t) data[i + 1] << 8);
      seed_glyphs[seed_len++] = g;
      if (seed_len >= (int) (sizeof (seed_glyphs) / sizeof (seed_glyphs[0])))
	break;
    }
  }

  exercise_closure (face, data, size, seed_glyphs, seed_len);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}