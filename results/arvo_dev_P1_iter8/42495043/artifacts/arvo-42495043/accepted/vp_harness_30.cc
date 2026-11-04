#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Route 1 (new): drive the parsed face through the shaping-side GSUB closure
 * entry point, hb_ot_shape_glyphs_closure, which internally calls
 * hb_ot_layout_lookups_substitute_closure over the same subtables
 * (Context/ChainContext -> Coverage Format2 -> RangeRecord::intersects). */
static void
tryShapeClosure (hb_face_t *face,
		 const hb_codepoint_t *text, unsigned text_len,
		 const hb_feature_t *features, unsigned num_features,
		 unsigned dir_sel)
{
  hb_font_t *font = hb_font_create (face);
  if (!font) return;

  hb_buffer_t *buffer = hb_buffer_create ();
  if (!buffer || !hb_buffer_allocation_successful (buffer))
  {
    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
    return;
  }

  hb_buffer_add_utf32 (buffer, (const uint32_t *) text, (int) text_len, 0, (int) text_len);
  hb_buffer_guess_segment_properties (buffer);

  hb_direction_t dirs[4] = {HB_DIRECTION_LTR, HB_DIRECTION_RTL,
			    HB_DIRECTION_TTB, HB_DIRECTION_BTT};
  if (dir_sel & 4)
    hb_buffer_set_direction (buffer, dirs[dir_sel & 3]);
  if (!HB_DIRECTION_IS_VALID (hb_buffer_get_direction (buffer)))
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);

  /* If the buffer is inert (failing allocator) the setters are no-ops;
   * never hand an invalid-props buffer to the shaper. */
  if (!hb_buffer_allocation_successful (buffer) ||
      !HB_DIRECTION_IS_VALID (hb_buffer_get_direction (buffer)))
  {
    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
    return;
  }

  hb_set_t *glyphs = hb_set_create ();
  if (glyphs && hb_set_allocation_successful (glyphs))
    hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);
  hb_set_destroy (glyphs);

  hb_buffer_destroy (buffer);
  hb_font_destroy (font);
}

static void
trySubset (hb_face_t *face,
	   const hb_codepoint_t text[],
	   int text_length,
	   bool drop_hints,
	   bool drop_layout,
	   bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);
  hb_set_t *codepoints = hb_subset_input_unicode_set (input);

  if (!drop_layout)
  {
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));
  }

  for (int i = 0; i < text_length; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);
  {
    hb_blob_t *blob = hb_face_reference_blob (result);
    unsigned int length;
    const char *data = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (data[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (blob);
  }
  hb_face_destroy (result);

  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a few control bytes from the END so the main PoC-shaped GSUB
   * container at the front is preserved verbatim as a valid seed. */
  unsigned dir_sel = 0;
  hb_codepoint_t text[16];
  unsigned text_len = 0;

  if (size >= 1)
    dir_sel = data[size - 1];

  /* Build a glyph/codepoint set from fuzzer bytes (same bytes->ids idea
   * the reference harness uses with text_from_data). */
  if (size >= sizeof (text) + 1)
  {
    uint32_t tmp[16];
    memcpy (tmp, data + size - sizeof (tmp) - 1, sizeof (tmp));
    for (unsigned i = 0; i < 16; i++)
      text[i] = (hb_codepoint_t) tmp[i];
    text_len = 16;
  }
  else
  {
    static const hb_codepoint_t base[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')' };
    memcpy (text, base, sizeof (base));
    text_len = sizeof (base) / sizeof (base[0]);
  }

  /* NEW ROUTE: drive the parsed face into the GSUB closure through the
   * shaping entry point before any subset/closure call. On the fixed build
   * this runs to completion and the fuzzer explores from here; on a build
   * where the RangeRecord over-read survives it is reached via the same
   * CoverageFormat2 path, but from a different public entry point. */
  tryShapeClosure (face, text, text_len,
		   /* features */ nullptr, /* num_features */ 0,
		   dir_sel);

  /* Also keep the subset route so the recorded PoC remains meaningful as a
   * seed and the same GSUB container is driven through hb_subset(). */
  trySubset (face, text, (int) text_len,
	     /* drop_hints */ false,
	     /* drop_layout */ false,
	     /* retain_gids */ (dir_sel & 8) != 0);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}