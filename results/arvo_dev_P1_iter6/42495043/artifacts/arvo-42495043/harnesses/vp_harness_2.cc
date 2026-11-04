#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/*
 * H3: drive the GSUB substitute-closure through the SHAPING path
 * (hb_ot_layout_lookups_substitute_closure / hb_ot_shape_glyphs_closure),
 * NOT the subset path.  This reaches the same unsanitized RangeRecord read
 * in OT::RangeRecord::intersects -> BEInt<unsigned short,2>::operator unsigned short
 * but along a route no accepted harness (which only drives hb_subset) exercises.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Build the face straight from the fuzz bytes, exactly like the reference
   * harness: same bytes->blob->face mapping, so the recorded PoC remains a
   * valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ----- Route 1: direct public GSUB substitute-closure entry points ----- */
  /* These call hb_ot_layout_lookups_substitute_closure internally, walking
   * the Context/Coverage/RangeRecord structures without re-sanitizing. */

  /* Carve a seed glyph set from the leading fuzz bytes so the closure has
   * live glyphs to iterate and intersect against the coverage tables. */
  hb_set_t *glyphs = hb_set_create ();
  {
    /* always include notdef and a few low gids to activate lookups */
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 2);
    unsigned n = size < 32 ? size : 32;
    for (unsigned i = 0; i + 1 < n; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[i] | ((hb_codepoint_t) data[i + 1] << 8);
      hb_set_add (glyphs, g);
    }
  }

  /* Collect the GSUB lookup indices and run the closure over ALL of them.
   * hb_ot_layout_collect_lookups + a per-lookup closure drives
   * hb_ot_layout_lookup_substitute_closure for each index. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				nullptr, nullptr, nullptr, lookups);

  /* Per-lookup entry: hb_ot_layout_lookup_substitute_closure. */
  {
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
    {
      hb_set_t *g = hb_set_create ();
      hb_set_union (g, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, li, g);
      hb_set_destroy (g);
    }
  }

  hb_set_destroy (lookups);

  /* ----- Route 2: the shaping closure path (hb_ot_shape_glyphs_closure) ----- */
  /* This is the H3 anchor: the shaping entry point that also drives
   * hb_ot_layout_lookups_substitute_closure, a path the subset-focused fix
   * may not harden. */
  {
    hb_font_t *font = hb_font_create (face);
    if (font)
    {
      hb_buffer_t *buffer = hb_buffer_create ();
      if (buffer)
      {
	/* Feed codepoints carved from the tail of the fuzz input (mirrors
	 * the reference harness's text_from_data trick), plus a fixed block
	 * of common ASCII so GSUB lookups activate. */
	static const hb_codepoint_t fixed_text[] =
	    { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	      '3', '@', '_', '%', '&', ')', '*', '$', '!' };
	for (unsigned i = 0; i < sizeof (fixed_text) / sizeof (fixed_text[0]); i++)
	  hb_buffer_add (buffer, fixed_text[i], i);

	hb_codepoint_t text_from_data[16];
	if (size >= sizeof (text_from_data))
	{
	  memcpy (text_from_data, data + size - sizeof (text_from_data),
		  sizeof (text_from_data));
	  for (unsigned i = 0; i < sizeof (text_from_data) / sizeof (text_from_data[0]); i++)
	    hb_buffer_add (buffer, text_from_data[i], i + 100);
	}

	hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
	hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
	hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
	hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

	hb_set_t *closure_glyphs = hb_set_create ();
	hb_set_union (closure_glyphs, glyphs);

	/* The H3 target entry point. */
	hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, closure_glyphs);

	hb_set_destroy (closure_glyphs);
	hb_buffer_destroy (buffer);
      }
      hb_font_destroy (font);
    }
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}