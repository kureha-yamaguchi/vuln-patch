#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/*
 * H4 harness: OT::intersected_coverage_glyphs (CoverageFormat1 variant).
 *
 * New route: instead of the subset plan path (hb_subset -> hb_subset_plan_create
 * -> _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features), which has
 * already yielded hb_set_t::resize SEGVs on teardown/bookkeeping, this harness
 * drives the SHAPING closure public entry point:
 *
 *   hb_ot_shape_glyphs_closure(font, buffer, ...)
 *     -> hb_ot_layout_lookups_substitute_closure
 *        -> GSUB closure -> ContextFormatN::closure
 *           -> context_closure_recurse_lookups
 *              -> intersected_coverage_glyphs  (Coverage::... / CoverageFormat1)
 *
 * We also drive hb_ot_layout_lookup_substitute_closure for each lookup index
 * directly (another public entry point into OT::closure / the Coverage path)
 * to reach the CoverageFormat1 glyphArray read with an under-bounded count.
 *
 * The font bytes come straight from the fuzzer (same bytes-to-API mapping as
 * the reference harness: raw blob -> hb_face_create). The recorded PoC is a
 * valid GSUB-bearing font and seeds this harness unchanged.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  /* Build a face directly from the fuzz bytes (no re-encoding). */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  if (!blob)
    return 0;

  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob);
  if (!face)
    return 0;

  /*
   * Route 1: direct per-lookup substitute closure.
   * This is a public entry point (hb_ot_layout_lookup_substitute_closure) that
   * no accepted harness has driven to a distinct crash. It maps directly onto
   * OT::closure -> Coverage iteration (CoverageFormat1 glyphArray / CoverageFormat2
   * rangeRecord), i.e. the H4 site.
   */
  {
    /* Carve a seed glyph set from the trailing fuzz bytes so the closure has
       live glyphs to intersect against, without touching the subset plan. */
    hb_set_t *glyphs = hb_set_create ();
    if (hb_set_allocation_successful (glyphs))
    {
      /* Seed with a handful of glyph ids carved from the input tail. */
      unsigned seeds = size < 32 ? size : 32;
      for (unsigned i = 0; i < seeds; i++)
      {
	hb_codepoint_t g = (hb_codepoint_t) data[size - 1 - i];
	hb_set_add (glyphs, g);
      }
      /* A couple of fixed low gids too, which commonly appear in coverage. */
      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, 1);
      hb_set_add (glyphs, 2);

      /* Collect GSUB lookups and run the per-lookup closure on each.
         This drives OT::closure / the Coverage path directly. */
      hb_set_t *lookups = hb_set_create ();
      if (hb_set_allocation_successful (lookups))
      {
	hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				      nullptr, nullptr, nullptr,
				      lookups);

	hb_codepoint_t li = HB_SET_VALUE_INVALID;
	unsigned guard = 0;
	while (hb_set_next (lookups, &li) && guard++ < 256)
	{
	  /* Public entry point into OT::closure for a single lookup. */
	  hb_ot_layout_lookup_substitute_closure (face, (unsigned) li, glyphs);
	}
      }
      hb_set_destroy (lookups);
    }
    hb_set_destroy (glyphs);
  }

  /*
   * Route 2: shaping-based substitution closure.
   * hb_ot_shape_glyphs_closure is a distinct public entry point that funnels
   * through hb_ot_layout_lookups_substitute_closure into the SAME GSUB context
   * closure / intersected_coverage_glyphs machinery, without constructing a
   * subset plan at all (so it avoids the already-found resize SEGV path).
   */
  {
    hb_font_t *font = hb_font_create (face);
    if (font)
    {
      hb_buffer_t *buffer = hb_buffer_create ();
      if (buffer && hb_buffer_allocation_successful (buffer))
      {
	/* Feed some codepoints carved from the input so shaping maps them to
	   glyphs and the closure has a non-empty working set. */
	hb_codepoint_t text[16];
	unsigned n = 0;
	for (unsigned i = 0; i + 1 < size && n < 16; i += 2)
	{
	  hb_codepoint_t cp = (hb_codepoint_t) data[i] |
			      ((hb_codepoint_t) data[i + 1] << 8);
	  if (cp == 0) cp = 'A' + (i & 15);
	  text[n++] = cp;
	}
	if (n == 0)
	{
	  text[n++] = 'A';
	  text[n++] = 'B';
	}

	hb_buffer_add_utf32 (buffer, text, (int) n, 0, (int) n);
	hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
	hb_buffer_guess_segment_properties (buffer);

	hb_set_t *out = hb_set_create ();
	if (hb_set_allocation_successful (out))
	{
	  /* Public shaping-closure entry point -> GSUB substitute closure. */
	  hb_ot_shape_glyphs_closure (font, buffer,
				      nullptr, 0,
				      out);
	}
	hb_set_destroy (out);
      }
      hb_buffer_destroy (buffer);
      hb_font_destroy (font);
    }
  }

  hb_face_destroy (face);
  return 0;
}