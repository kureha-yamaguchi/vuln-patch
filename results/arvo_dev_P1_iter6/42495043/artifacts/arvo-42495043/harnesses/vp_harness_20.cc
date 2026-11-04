#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3 route: drive GSUB substitute closure through the SHAPING path, not the
 * subset path. We reach OT::ContextFormat3::closure ->
 * context_closure_lookup -> context_closure_recurse_lookups ->
 * intersected_coverage_glyphs -> CoverageFormat2::intersected_coverage_glyphs
 * -> RangeRecord::intersects -> BEInt<unsigned short,2>::operator unsigned short
 * via:
 *   hb_ot_shape_glyphs_closure()  (public, hb-ot.h)
 *   hb_ot_layout_lookups_substitute_closure()  (public, hb-ot.h)
 *   hb_ot_layout_lookup_substitute_closure()    (public, hb-ot.h)
 *
 * None of these public entry points are called by the accepted subset-path
 * harnesses; they open a shaping-side route into the same unsanitized
 * RangeRecord iteration.
 *
 * The recorded PoC bytes are passed to hb_face_create verbatim, exactly as
 * the reference subset fuzzer does, so the seed stays valid. We then build a
 * font and shape-closure over fuzzer-controlled codepoints, and also iterate
 * every GSUB lookup directly through the single/lookups substitute closure.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes-to-API mapping as the reference harness: the raw font blob. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a handful of codepoints from the tail of the input so the fuzzer
   * controls the text that activates GSUB lookups. */
  hb_codepoint_t text_from_data[16];
  memset (text_from_data, 0, sizeof (text_from_data));
  unsigned text_count = 0;
  if (size >= sizeof (text_from_data))
  {
    memcpy (text_from_data, data + size - sizeof (text_from_data),
	    sizeof (text_from_data));
    text_count = sizeof (text_from_data) / sizeof (hb_codepoint_t);
  }

  /* ---- Route A: shaping-side glyphs closure ---- */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    static const hb_codepoint_t fixed_text[] =
      { 'A', 'B', 'C', 'D', 'E', 'f', 'i', 'l' };
    for (unsigned i = 0; i < sizeof (fixed_text) / sizeof (fixed_text[0]); i++)
      hb_buffer_add (buffer, fixed_text[i], i);
    for (unsigned i = 0; i < text_count; i++)
      hb_buffer_add (buffer, text_from_data[i], (unsigned) (8 + i));

    hb_set_t *glyphs = hb_set_create ();
    /* This public entry drives hb_ot_layout_lookups_substitute_closure over
     * the GSUB closure path — the shaping-side variant of the subset path. */
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);

    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  /* ---- Route B: direct layout closure over all GSUB lookups ---- */
  {
    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookup_indices);

    /* Seed glyph set from fuzzed codepoints and a few fixed ones so the
     * closure walks a non-empty active glyph set into Coverage/RangeRecord. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (unsigned i = 1; i < 16; i++)
      hb_set_add (glyphs, i);
    for (unsigned i = 0; i < text_count; i++)
      hb_set_add (glyphs, text_from_data[i] & 0xFFFFu);

    /* Whole-table closure: hb_ot_layout_lookups_substitute_closure with the
     * collected lookup set. */
    hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs);

    /* Per-lookup closure: hb_ot_layout_lookup_substitute_closure. Iterating
     * individual lookup indices reaches OT::SubstLookup::closure for each one,
     * driving the same unsanitized RangeRecord reads through a different
     * public entry. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID;
	 hb_set_next (lookup_indices, &li);)
    {
      hb_set_t *per = hb_set_create ();
      hb_set_add (per, 0);
      for (unsigned i = 1; i < 8; i++)
	hb_set_add (per, i);
      for (unsigned i = 0; i < text_count; i++)
	hb_set_add (per, text_from_data[i] & 0xFFFFu);
      hb_ot_layout_lookup_substitute_closure (face, li, per);
      hb_set_destroy (per);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookup_indices);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}