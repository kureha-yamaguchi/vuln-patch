#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3 variant: reach the GSUB substitute-closure RangeRecord overflow through
 * the SHAPING / layout-closure public API, not the subset path.
 *
 * Route (new, not walked by the accepted set which goes through hb_subset ->
 * hb_subset_plan_create -> _populate_gids_to_retain):
 *
 *   hb_face_create (PoC bytes, unchanged mapping)
 *     -> hb_ot_layout_collect_lookups           (enumerate GSUB lookups)
 *     -> hb_ot_layout_lookup_substitute_closure (per-lookup closure, route-in)
 *     -> hb_ot_layout_lookups_substitute_closure(set-of-lookups closure)
 *     -> hb_ot_shape_glyphs_closure             (shaping closure over a buffer)
 *
 * All four of these drive the SAME GSUB ContextFormat3 / CoverageFormat2
 * RangeRecord walk that overflows in BEInt::operator unsigned short, but none
 * of them is the subset plan path, so this opens genuinely different region
 * entry points (hb_ot_layout_lookup_substitute_closure, hb_ot_shape_glyphs_closure).
 *
 * The seed bytes are passed to hb_blob_create / hb_face_create exactly as the
 * reference harness does (READONLY, no re-encoding), so the recorded PoC stays
 * a valid seed.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ----- Route A: per-lookup substitute closure (hb_ot_layout_lookup_substitute_closure) ----- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    /* Seed the glyph set from the input bytes so the closure has active
     * glyphs to intersect against the (malformed) coverage tables. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (size_t i = 0; i + 1 < size && i < 64; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add (glyphs, g & 0xFFFFu);
    }

    /* Walk each lookup individually -> hb_ot_layout_lookup_substitute_closure
     * -> OT::...::closure -> the RangeRecord intersection walk. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    /* And the whole-set variant through hb_ot_layout_lookups_substitute_closure. */
    hb_set_t *glyphs2 = hb_set_create ();
    hb_set_add (glyphs2, 0);
    for (size_t i = 0; i + 1 < size && i < 64; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add (glyphs2, g & 0xFFFFu);
    }
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs2);

    hb_set_destroy (glyphs2);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ----- Route B: shaping-driven closure (hb_ot_shape_glyphs_closure) ----- */
  {
    hb_font_t *font = hb_font_create (face);

    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    /* Carve shaped text from the tail of the fuzz bytes so mutations vary it. */
    size_t text_bytes = size < 64 ? size : 64;
    size_t off = size - text_bytes;
    unsigned added = 0;
    for (size_t i = 0; i + 1 < text_bytes; i += 2)
    {
      hb_codepoint_t cp = (hb_codepoint_t) ((data[off + i] << 8) | data[off + i + 1]);
      hb_buffer_add (buffer, cp, added++);
    }
    /* Ensure at least some content so the closure actually runs. */
    if (added == 0)
    {
      static const hb_codepoint_t seed[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
      for (unsigned i = 0; i < sizeof (seed) / sizeof (seed[0]); i++)
	hb_buffer_add (buffer, seed[i], i);
    }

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