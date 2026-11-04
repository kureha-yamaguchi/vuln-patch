#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3 variant: drive the GSUB substitute-closure through the SHAPING path
 * (hb_ot_shape_glyphs_closure) and the per-lookup closure entry
 * (hb_ot_layout_lookup_substitute_closure), rather than the subset plan.
 *
 * Both of these public entry points funnel into
 * hb_ot_layout_lookups_substitute_closure -> GSUB closure walk ->
 * ContextFormat3::closure -> context_closure_lookup ->
 * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects -> the overflowing BEInt read.
 *
 * This opens a new route into the region:
 *   - hb_font_create / hb_font_set_scale
 *   - hb_buffer_* shaping-buffer construction
 *   - hb_ot_shape_glyphs_closure           <- shaping closure entry
 *   - hb_ot_layout_lookup_substitute_closure (per-lookup closure)
 * none of which the subset-plan path exercises.
 *
 * The PoC bytes are passed to hb_face_create exactly as the reference harness
 * does (no re-encoding, no length prefix), so the recorded PoC remains a valid
 * seed; the fuzzer owns the GSUB coverage/range fields and the shaped text.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes-to-API mapping as the reference harness: PoC -> blob -> face. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Build a font over the malformed face so we can take the shaping route. */
  hb_font_t *font = hb_font_create (face);
  hb_font_set_scale (font, 1000, 1000);

  /* --- Route 1: shaping closure (hb_ot_shape_glyphs_closure). --- */
  {
    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    /* Carve shaped text codepoints from the fuzz input so mutations drive
     * which glyphs seed the closure; fall back to a fixed set when tiny. */
    if (size >= 8)
    {
      unsigned n = (size / 4);
      if (n > 32) n = 32;
      for (unsigned i = 0; i < n; i++)
      {
	hb_codepoint_t cp =
	  (hb_codepoint_t) data[i * 4 + 0] |
	  ((hb_codepoint_t) data[i * 4 + 1] << 8) |
	  ((hb_codepoint_t) data[i * 4 + 2] << 16);
	cp &= 0x10FFFFu;
	if (cp == 0) cp = 'A';
	hb_buffer_add (buffer, cp, i);
      }
    }
    else
    {
      const hb_codepoint_t text[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_buffer_add (buffer, text[i], i);
    }

    hb_set_t *glyphs = hb_set_create ();
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);

    hb_buffer_destroy (buffer);
  }

  /* --- Route 2: per-lookup substitute closure over every GSUB lookup. ---
   * This drives the same GSUB Context/Coverage closure walk through the
   * single-lookup public entry point hb_ot_layout_lookup_substitute_closure,
   * which seeds the glyph set with a fuzz-controlled start glyph so the
   * RangeRecord intersection is actually exercised. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookups, &lookup_index))
    {
      hb_set_t *glyphs = hb_set_create ();

      /* Seed with a few glyph ids carved from the input so the closure
       * filter has active glyphs to intersect against the coverage. */
      hb_set_add (glyphs, 0);
      if (size >= 2)
      {
	hb_codepoint_t g0 =
	  (hb_codepoint_t) data[0] | ((hb_codepoint_t) data[1] << 8);
	hb_set_add (glyphs, g0 & 0xFFFFu);
      }
      if (size >= 4)
      {
	hb_codepoint_t g1 =
	  (hb_codepoint_t) data[2] | ((hb_codepoint_t) data[3] << 8);
	hb_set_add (glyphs, g1 & 0xFFFFu);
      }

      hb_ot_layout_lookup_substitute_closure (face,
					      (unsigned int) lookup_index,
					      glyphs);

      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookups);
  }

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}