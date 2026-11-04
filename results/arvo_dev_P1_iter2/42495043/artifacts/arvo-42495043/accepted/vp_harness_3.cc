#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * Sibling-route harness for the GSUB closure heap-buffer-overflow in
 * BEInt<unsigned short,2>::operator unsigned short, reached through
 * OT::context_closure_recurse_lookups / CoverageFormat2::intersected_coverage_glyphs.
 *
 * The accepted harnesses reach the region through hb_subset / hb_subset_plan_create
 * and through hb_ot_layout_lookups_substitute_closure directly.  This harness opens a
 * DIFFERENT public route: the font/buffer shaping-closure entry point
 * hb_ot_shape_glyphs_closure(), which internally runs the GSUB substitution closure
 * over the shaped buffer glyphs.  It also drives hb_ot_layout_lookup_substitute_closure
 * (the per-lookup public entry) which no accepted harness calls.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Route 1: font/buffer shaping-closure entry point.
   * This takes the font/buffer closure entry point that no accepted harness uses,
   * running GSUB substitution closure over the buffer's glyphs. */
  hb_font_t *font = hb_font_create (face);
  if (font)
  {
    /* Build a buffer seeded from the fuzzer bytes as codepoints. */
    hb_buffer_t *buffer = hb_buffer_create ();
    if (buffer)
    {
      /* Carve codepoints from the input tail (same byte-source as reference
       * harness uses for its text_from_data). */
      size_t ncp = 0;
      hb_codepoint_t cps[32];
      for (size_t i = 0; i + 1 < size && ncp < 32; i += 2)
      {
	hb_codepoint_t cp = (hb_codepoint_t) data[i] | ((hb_codepoint_t) data[i + 1] << 8);
	if (cp == 0) cp = 0x41 + (hb_codepoint_t) (ncp & 0x3f);
	cps[ncp++] = cp;
      }
      if (ncp == 0)
      {
	static const hb_codepoint_t fallback[] =
	  { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z' };
	for (size_t i = 0; i < sizeof (fallback) / sizeof (fallback[0]); i++)
	  cps[ncp++] = fallback[i];
      }

      for (size_t i = 0; i < ncp; i++)
	hb_buffer_add (buffer, cps[i], (unsigned) i);

      hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
      hb_buffer_guess_segment_properties (buffer);

      hb_set_t *glyphs = hb_set_create ();
      /* This drives GSUB substitution closure through the font/buffer path. */
      hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
      hb_set_destroy (glyphs);

      hb_buffer_destroy (buffer);
    }
    hb_font_destroy (font);
  }

  /* Route 2: per-lookup public substitute-closure entry point.
   * hb_ot_layout_lookup_substitute_closure() -> SubstLookup::closure ->
   * ContextFormat3::closure -> context_closure_lookup, same crash region,
   * reached one lookup at a time rather than all at once. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    /* Seed the glyph set from the fuzzer bytes. */
    hb_set_t *glyphs = hb_set_create ();
    for (size_t i = 0; i + 1 < size; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[i] | ((hb_codepoint_t) data[i + 1] << 8);
      hb_set_add (glyphs, g);
      if (hb_set_get_population (glyphs) > 64) break;
    }
    hb_set_add (glyphs, 0);

    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookups, &lookup_index))
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}