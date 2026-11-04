#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3-style route into the same RangeRecord / CoverageFormat2 intersection
 * code, but through the SHAPING closure public entry point
 * hb_ot_shape_glyphs_closure(), plus the per-lookup substitute-closure
 * entry hb_ot_layout_lookup_substitute_closure().  Neither of these drives
 * the subset plan machinery that the accepted harnesses already walk, so
 * this opens a genuinely different route into
 * OT::context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects -> BEInt<unsigned short,2>::operator unsigned short.
 *
 * The whole font body is the fuzzer-owned (data,size); the PoC seeds this
 * harness exactly as it seeds the reference subset harness.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Route A: per-lookup and bulk substitute-closure over GSUB ---- */
  {
    /* Collect all GSUB lookup indices, then drive closure over them.
     * This reaches hb_ot_layout_lookups_substitute_closure ->
     * SubstLookup::dispatch<hb_closure_context_t> -> ContextFormat3::closure
     * -> context_closure_recurse_lookups -> intersected_coverage_glyphs
     * without going through hb_subset / hb_subset_plan_create at all. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    /* Seed the glyph working set with some glyphs carved from the fuzz
     * bytes so the closure iteration actually visits coverage ranges. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    {
      /* Carve a handful of glyph ids from the tail of the input, giving
       * the fuzzer full control over which glyphs drive the intersection. */
      size_t n = size >= 8 ? 8 : size;
      for (size_t i = 0; i + 1 < n; i += 2)
      {
	hb_codepoint_t g = (hb_codepoint_t) ((data[size - 1 - i] << 8) |
					     data[size - 2 - i]);
	hb_set_add (glyphs, g);
      }
    }

    /* First exercise the single-lookup public entry for each index. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
    {
      hb_set_t *per = hb_set_create ();
      hb_set_union (per, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, (unsigned) li, per);
      hb_set_destroy (per);
    }

    /* Then the bulk substitute-closure entry over all collected lookups. */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ---- Route B: shaping-time glyph closure ---- */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    /* Feed codepoints carved from the fuzz input into the buffer. */
    {
      size_t n = size >= 16 ? 16 : size;
      for (size_t i = 0; i < n; i++)
	hb_buffer_add (buffer, (hb_codepoint_t) (data[i] ? data[i] : 'A'), i);
      if (n == 0)
	hb_buffer_add (buffer, 'A', 0);
    }

    hb_set_t *glyphs = hb_set_create ();
    /* hb_ot_shape_glyphs_closure runs the shaping closure which calls
     * hb_ot_layout_lookups_substitute_closure internally -- a route the
     * subset-focused harnesses never take. */
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);

    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}