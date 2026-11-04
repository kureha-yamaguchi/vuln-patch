#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H8 variant, re-routed.
 *
 * hb_subset_plan_create / hb_subset_plan_destroy are not in a public header in
 * this checkout (compile error proved it), so we cannot call them directly.
 * Instead this harness opens a genuinely different public route into the SAME
 * root-cause region (GSUB CoverageFormat2 RangeRecord read reached through the
 * closure walk):
 *
 *   hb_ot_layout_lookup_substitute_closure (per-lookup closure)
 *
 * This is a public entry point into the GSUB closure machinery that the
 * subset-plan route (_gsub_closure_glyphs_lookups_features ->
 * hb_ot_layout_lookups_substitute_closure) also reaches, but it drives the
 * closure ONE LOOKUP AT A TIME with a caller-chosen seed glyph set, which is a
 * different call shape than the subset path.  Every RangeRecord/Coverage read
 * that the subset path trusts is re-exercised here, but from a different driver
 * and with fuzzer-controlled seed glyphs, lookup selection, and iteration.
 *
 * We seed the output set with glyphs carved from the fuzz bytes (not clamped),
 * so the intersects()/intersected_coverage_glyphs() walk sees controlled
 * glyph-set contents while iterating the (possibly truncated) RangeRecord
 * arrays.
 *
 * We also optionally drive the shaping closure (hb_ot_shape_glyphs_closure),
 * another public entry into hb_ot_layout_lookups_substitute_closure, to open a
 * second distinct route in a single harness.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8)
    return 0;

  /* Carve control bytes from the front; the remainder is the font body.
     Keep the PoC's bytes-to-face mapping: the whole buffer is the face. */
  uint8_t ctrl0 = data[0];
  uint8_t ctrl1 = data[1];

  /* Face is built from the entire fuzz buffer, same as the reference harness. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- Route 1: per-lookup GSUB substitute closure ---------------------- */
  {
    /* Collect GSUB lookups. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    /* Seed glyph set from fuzz bytes (NOT clamped to safe values). */
    hb_set_t *glyphs = hb_set_create ();
    /* A spread of glyph ids carved from the input so intersects() has real
       work to do against the (possibly truncated) RangeRecord arrays. */
    unsigned seed_count = (size > 32) ? 32u : (unsigned) size;
    for (unsigned i = 0; i < seed_count; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[i];
      g |= ((hb_codepoint_t) data[(i + 1) % size]) << 8;
      hb_set_add (glyphs, g & 0xFFFFu);
    }
    /* Also seed a couple of extreme values from the control bytes. */
    hb_set_add (glyphs, (hb_codepoint_t) (ctrl0 | ((unsigned) ctrl1 << 8)));
    hb_set_add (glyphs, 0);

    /* Drive the closure one lookup at a time -- a public entry point that no
       accepted harness calls on a per-lookup basis. */
    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    unsigned budget = 64;
    while (hb_set_next (lookups, &lookup_index) && budget--)
    {
      hb_ot_layout_lookup_substitute_closure (face,
					      (unsigned int) lookup_index,
					      glyphs);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* --- Route 2: shaping closure (another public driver of the same code) - */
  if (ctrl0 & 1)
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    /* Feed codepoints carved from fuzz bytes. */
    unsigned n = (size > 16) ? 16u : (unsigned) size;
    for (unsigned i = 0; i < n; i++)
      hb_buffer_add (buffer, (hb_codepoint_t) ('A' + (data[i] & 0x3f)), i);

    hb_set_t *out = hb_set_create ();
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, out);
    hb_set_destroy (out);

    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}