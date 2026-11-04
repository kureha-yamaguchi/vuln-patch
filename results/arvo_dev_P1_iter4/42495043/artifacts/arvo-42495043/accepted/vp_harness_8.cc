#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

/* Route under test (H6): shaping-closure entry point.
 *   hb_ot_shape_glyphs_closure -> shape plan feature map -> collect GSUB lookups
 *   -> hb_ot_layout_lookups_substitute_closure -> Lookup::closure
 *   -> Context/ChainContext closure -> intersected_coverage_glyphs
 *   -> RangeRecord::intersects.
 * The whole (data, size) is the font blob, exactly as in the reference harness,
 * so the recorded PoC remains a meaningful seed. */

static void
shapeClosure (hb_font_t *font,
	      hb_face_t *face,
	      const hb_codepoint_t *text, unsigned text_len,
	      const hb_feature_t *features, unsigned num_features,
	      hb_script_t script,
	      bool prefill)
{
  hb_buffer_t *buffer = hb_buffer_create ();
  hb_buffer_add_utf32 (buffer, text, (int) text_len, 0, (int) text_len);
  if (script != HB_SCRIPT_INVALID)
    hb_buffer_set_script (buffer, script);
  hb_buffer_guess_segment_properties (buffer);

  hb_set_t *glyphs = hb_set_create ();
  if (prefill)
  {
    /* Seed the closure with real glyph ids so lookups' coverage intersects. */
    unsigned num_glyphs = hb_face_get_glyph_count (face);
    unsigned lim = num_glyphs < 64 ? num_glyphs : 64;
    for (unsigned g = 0; g < lim; g++)
      hb_set_add (glyphs, g);
    for (unsigned i = 0; i < text_len; i++)
      hb_set_add (glyphs, text[i] & 0xFFFFu);
  }

  hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);

  hb_set_destroy (glyphs);
  hb_buffer_destroy (buffer);
}

static void
trySubsetOnce (hb_face_t *face, const hb_codepoint_t *text, unsigned text_len)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));
  for (unsigned i = 0; i < text_len; i++)
    hb_set_add (codepoints, text[i]);
  hb_face_t *result = hb_subset (face, input);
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

  const hb_codepoint_t default_text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
  const unsigned default_len = sizeof (default_text) / sizeof (default_text[0]);

  /* 1) Shaping closure with default features (shaper adds ccmp/locl/liga/...). */
  shapeClosure (font, face, default_text, default_len, nullptr, 0,
		HB_SCRIPT_LATIN, true);

  /* 2) Fuzzer-carved text, features and script from the tail of the input. */
  hb_codepoint_t text_from_data[16];
  if (size > sizeof (text_from_data) + 12)
  {
    memcpy (text_from_data, data + size - sizeof (text_from_data),
	    sizeof (text_from_data));
    unsigned text_len = sizeof (text_from_data) / sizeof (hb_codepoint_t);

    const uint8_t *p = data + size - sizeof (text_from_data) - 12;
    hb_feature_t features[3];
    unsigned num_features = 0;
    /* Two raw tags from fuzz bytes (lets the fuzzer match any feature tag
     * present in the font's FeatureList), plus one well-known tag. */
    for (unsigned k = 0; k < 2; k++)
    {
      hb_tag_t t = HB_TAG (p[4*k], p[4*k+1], p[4*k+2], p[4*k+3]);
      features[num_features].tag = t;
      features[num_features].value = 1;
      features[num_features].start = HB_FEATURE_GLOBAL_START;
      features[num_features].end = HB_FEATURE_GLOBAL_END;
      num_features++;
    }
    static const hb_tag_t known[] = {
      HB_TAG ('s','m','c','p'), HB_TAG ('d','l','i','g'), HB_TAG ('s','s','0','1'),
      HB_TAG ('c','a','l','t'), HB_TAG ('t','e','s','t'), HB_TAG ('s','a','l','t'),
      HB_TAG ('i','n','i','t'), HB_TAG ('c','c','m','p')
    };
    features[num_features].tag = known[p[8] & 7];
    features[num_features].value = 1;
    features[num_features].start = HB_FEATURE_GLOBAL_START;
    features[num_features].end = HB_FEATURE_GLOBAL_END;
    num_features++;

    static const hb_script_t scripts[] = {
      HB_SCRIPT_INVALID, HB_SCRIPT_LATIN, HB_SCRIPT_ARABIC, HB_SCRIPT_DEVANAGARI,
      HB_SCRIPT_HEBREW, HB_SCRIPT_THAI, HB_SCRIPT_HANGUL, HB_SCRIPT_MYANMAR
    };
    hb_script_t script = scripts[p[9] & 7];
    bool prefill = (p[10] & 1) == 0;

    shapeClosure (font, face, text_from_data, text_len,
		  features, num_features, script, prefill);
    /* Same parsed state, without the extra features (default map only). */
    shapeClosure (font, face, text_from_data, text_len,
		  nullptr, 0, script, !prefill);
  }

  /* 3) Anchor: the reference subset path over the same face. */
  trySubsetOnce (face, default_text, default_len);

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}