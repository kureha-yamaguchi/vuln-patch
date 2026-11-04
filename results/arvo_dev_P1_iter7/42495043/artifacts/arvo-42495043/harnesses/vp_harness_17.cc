#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

/* Route H3: shaping-side closure entry (hb_ot_shape_glyphs_closure), which
 * builds a shape plan, collects GSUB lookups for the plan's features and
 * then runs hb_ot_layout_lookups_substitute_closure over the same GSUB
 * contextual / coverage data the subsetter walks. */

static const hb_script_t kScripts[] = {
  HB_SCRIPT_LATIN, HB_SCRIPT_ARABIC, HB_SCRIPT_DEVANAGARI, HB_SCRIPT_HANGUL,
  HB_SCRIPT_KHMER, HB_SCRIPT_MYANMAR, HB_SCRIPT_THAI, HB_SCRIPT_HEBREW
};

static const hb_tag_t kFeatureTags[] = {
  HB_TAG ('l','i','g','a'), HB_TAG ('c','c','m','p'), HB_TAG ('r','l','i','g'),
  HB_TAG ('c','a','l','t'), HB_TAG ('s','m','c','p'), HB_TAG ('d','l','i','g'),
  HB_TAG ('l','o','c','l'), HB_TAG ('s','s','0','1')
};

static void
tryShapeClosure (hb_font_t *font,
		 const hb_codepoint_t *text, unsigned text_len,
		 uint8_t script_sel, uint8_t feat_bits, uint8_t feat_vals)
{
  hb_buffer_t *buffer = hb_buffer_create ();
  hb_buffer_add_utf32 (buffer, text, (int) text_len, 0, (int) text_len);
  hb_buffer_guess_segment_properties (buffer);
  if (script_sel & 0x80)
  {
    hb_script_t script = kScripts[script_sel % (sizeof (kScripts) / sizeof (kScripts[0]))];
    hb_buffer_set_script (buffer, script);
    hb_direction_t dir = hb_script_get_horizontal_direction (script);
    if (dir == HB_DIRECTION_INVALID) dir = HB_DIRECTION_LTR;
    hb_buffer_set_direction (buffer, dir);
  }

  hb_feature_t features[8];
  unsigned num_features = 0;
  for (unsigned i = 0; i < 8; i++)
  {
    if (!(feat_bits & (1u << i))) continue;
    features[num_features].tag = kFeatureTags[i];
    features[num_features].value = (feat_vals >> i) & 1;
    features[num_features].start = HB_FEATURE_GLOBAL_START;
    features[num_features].end = HB_FEATURE_GLOBAL_END;
    num_features++;
  }

  hb_set_t *glyphs = hb_set_create ();
  hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);

  /* Re-entrant use: feed the closure result back into a second closure
   * over the same face, exercising the closure machinery with a larger
   * starting glyph set. */
  hb_set_t *glyphs2 = hb_set_create ();
  hb_set_union (glyphs2, glyphs);
  hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs2);

  hb_set_destroy (glyphs2);
  hb_set_destroy (glyphs);
  hb_buffer_destroy (buffer);
}

static void
trySubset (hb_face_t *face,
	   const hb_codepoint_t text[],
	   int text_length,
	   uint8_t flags)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, flags & 1);
  hb_subset_input_set_retain_gids (input, flags & 4);
  hb_set_t *codepoints = hb_subset_input_unicode_set (input);

  if (!(flags & 2))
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
    const char *d = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (d[i]) ++bytes_count;
    (void) bytes_count;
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
  hb_font_t *font = hb_font_create (face);
  hb_ot_font_set_funcs (font);

  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
  const unsigned text_len = sizeof (text) / sizeof (text[0]);

  uint8_t script_sel = 0, feat_bits = 0, feat_vals = 0;
  if (size >= 3)
  {
    script_sel = data[size - 1];
    feat_bits = data[size - 2];
    feat_vals = data[size - 3];
  }

  /* New route first: shaping-side GSUB closure. */
  tryShapeClosure (font, text, text_len, 0, 0, 0);
  if (size >= 3)
    tryShapeClosure (font, text, text_len, script_sel, feat_bits, feat_vals);

  hb_codepoint_t text_from_data[16];
  bool have_tail = size > sizeof (text_from_data) + 1;
  uint8_t flags = 0;
  if (have_tail)
  {
    memcpy (text_from_data, data + size - sizeof (text_from_data),
	    sizeof (text_from_data));
    flags = data[size - sizeof (text_from_data) - 1];
    for (unsigned i = 0; i < 16; i++)
      text_from_data[i] &= 0x10FFFFu;
    tryShapeClosure (font, text_from_data, 16, script_sel | 0x80, feat_bits, feat_vals);
  }

  /* Anchor: the subset path the PoC was shaped for. */
  trySubset (face, text, (int) text_len, 0);
  if (have_tail)
    trySubset (face, text_from_data, 16, flags);

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}