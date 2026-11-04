#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

/* Public shaping / layout API declarations we drive this harness through.
 * These are the H3 route: the shaping closure path rather than the subset path. */
#include "hb.h"
#include "hb-ot.h"

/*
 * H3 route: hb_ot_shape_glyphs_closure (the shaping closure entry point) and
 * hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure.
 *
 * The recorded PoC crashes inside OT::RangeRecord::intersects during a GSUB
 * ContextFormat3 closure walk.  The accepted harnesses reach that walk via the
 * subset path (hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain).
 * This harness instead reaches the SAME closure driver through the public
 * *shaping* API: build a face from the fuzz bytes (same bytes-to-API mapping as
 * the reference harness), make a font + buffer with fuzzer-controlled text, and
 * call hb_ot_shape_glyphs_closure, which internally calls
 * hb_ot_layout_lookups_substitute_closure over the same malformed GSUB tables.
 *
 * We also directly exercise hb_ot_layout_lookup_substitute_closure for each
 * collected GSUB lookup index, driving per-lookup substitute closure — a route
 * no accepted harness walks.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  /* Same construction as the reference harness: pass (data, size) straight to
   * hb_blob_create / hb_face_create with no re-encoding.  This keeps the PoC a
   * valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- New route 1: per-lookup GSUB substitute closure. ---------------- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    /* Seed a glyph set with fuzzer-controlled glyph ids so the closure has
     * something to intersect against. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    {
      /* carve a few glyph ids from the leading bytes */
      size_t n = size < 8 ? size : 8;
      for (size_t i = 0; i + 1 < n; i += 2)
      {
	hb_codepoint_t g = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
	hb_set_add (glyphs, g);
      }
    }

    /* Drive the collected-lookups closure (all GSUB lookups at once). */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    /* Drive per-lookup closure: a different public entry point. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* --- New route 2: shaping-based glyphs closure. --------------------- */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    /* Carve fuzzer-controlled codepoints from the tail of the input, matching
     * the reference harness's "text from data" idea. */
    hb_codepoint_t text_from_data[16];
    unsigned text_len = 0;
    if (size > sizeof (text_from_data))
    {
      memcpy (text_from_data,
	      data + size - sizeof (text_from_data),
	      sizeof (text_from_data));
      text_len = sizeof (text_from_data) / sizeof (hb_codepoint_t);
    }

    static const hb_codepoint_t fallback_text[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2' };

    if (text_len)
      for (unsigned i = 0; i < text_len; i++)
	hb_buffer_add (buffer, text_from_data[i], i);
    else
      for (unsigned i = 0; i < sizeof (fallback_text) / sizeof (fallback_text[0]); i++)
	hb_buffer_add (buffer, fallback_text[i], i);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);

    /* The anchored call: shaping closure walks the same GSUB closure driver. */
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);

    hb_set_destroy (glyphs);
    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}