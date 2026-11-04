#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

static const hb_script_t kScripts[] = {
  HB_SCRIPT_LATIN, HB_SCRIPT_ARABIC, HB_SCRIPT_DEVANAGARI, HB_SCRIPT_HEBREW,
  HB_SCRIPT_THAI, HB_SCRIPT_KHMER, HB_SCRIPT_MYANMAR, HB_SCRIPT_HANGUL,
  HB_SCRIPT_COMMON, HB_SCRIPT_BENGALI, HB_SCRIPT_SYRIAC, HB_SCRIPT_TIBETAN
};

static void
check_superset (const hb_set_t *before, const hb_set_t *after, const char *where)
{
  if (!hb_set_allocation_successful (before) || !hb_set_allocation_successful (after))
    return;
  hb_codepoint_t g = HB_SET_VALUE_INVALID;
  while (hb_set_next (before, &g))
  {
    if (!hb_set_has (after, g))
    {
      fprintf (stderr, "[oracle:closure-superset] %s dropped seeded glyph %u\n", where, g);
      std::abort ();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);
  hb_font_t *font = hb_font_create (face);
  hb_ot_font_set_funcs (font);

  /* Carve configuration from the tail of the input (font bytes untouched). */
  hb_tag_t feat_tag = HB_TAG ('l','i','g','a');
  unsigned feat_value = 1;
  unsigned script_sel = 0;
  unsigned dir_sel = 0;
  uint8_t flags = 0;
  hb_codepoint_t text[16] = {
    'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3', '@', '_', '%', '&', '!'
  };
  unsigned text_len = 16;

  if (size >= 40)
  {
    const uint8_t *t = data + size - 40;
    feat_tag = HB_TAG (t[0], t[1], t[2], t[3]);
    feat_value = t[4];
    script_sel = t[5];
    dir_sel = t[6];
    flags = t[7];
    memcpy (text, t + 8, 32);
    text_len = 8;
    for (unsigned i = 0; i < text_len; i++)
      text[i] &= 0x10FFFF;
  }

  hb_buffer_t *buffer = hb_buffer_create ();
  hb_buffer_add_codepoints (buffer, text, text_len, 0, text_len);
  hb_buffer_set_script (buffer, kScripts[script_sel % (sizeof (kScripts) / sizeof (kScripts[0]))]);
  switch (dir_sel & 3) {
    case 1: hb_buffer_set_direction (buffer, HB_DIRECTION_RTL); break;
    case 2: hb_buffer_set_direction (buffer, HB_DIRECTION_TTB); break;
    default: break;
  }
  if (flags & 0x10)
    hb_buffer_set_language (buffer, hb_language_from_string ("tr", -1));
  hb_buffer_guess_segment_properties (buffer);

  hb_feature_t features[2];
  features[0].tag = feat_tag;
  features[0].value = feat_value;
  features[0].start = HB_FEATURE_GLOBAL_START;
  features[0].end = HB_FEATURE_GLOBAL_END;
  features[1].tag = HB_TAG ('c','a','l','t');
  features[1].value = (flags & 1) ? 0 : 1;
  features[1].start = HB_FEATURE_GLOBAL_START;
  features[1].end = HB_FEATURE_GLOBAL_END;
  unsigned num_features = (flags & 2) ? 1 : 2;

  /* Seed glyphs: a range of real glyph ids so coverage tables intersect. */
  unsigned glyph_count = hb_face_get_glyph_count (face);
  unsigned seed_hi = glyph_count ? glyph_count - 1 : 0;
  if (seed_hi > 1023) seed_hi = 1023;

  /* Route 1: shape-plan driven lookup selection, then the closure. */
  {
    hb_segment_properties_t props;
    hb_buffer_get_segment_properties (buffer, &props);
    const char *shapers[] = {"ot", nullptr};
    hb_shape_plan_t *plan = hb_shape_plan_create_cached (face, &props,
							 features, num_features,
							 shapers);
    hb_set_t *lookups = hb_set_create ();
    hb_ot_shape_plan_collect_lookups (plan, HB_OT_TAG_GSUB, lookups);

    hb_set_t *seed = hb_set_create ();
    hb_set_add_range (seed, 0, seed_hi);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    check_superset (seed, glyphs, "lookups_substitute_closure(plan lookups)");

    hb_set_destroy (glyphs);
    hb_set_destroy (seed);
    hb_set_destroy (lookups);
    hb_shape_plan_destroy (plan);
  }

  /* Route 2: the public shaping closure entry point (H2). */
  {
    hb_set_t *seed = hb_set_create ();
    hb_set_add_range (seed, 0, (flags & 4) ? 0 : seed_hi);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);
    check_superset (seed, glyphs, "hb_ot_shape_glyphs_closure");

    /* Re-entrant use: close again over the result. */
    hb_set_t *again = hb_set_create ();
    hb_set_union (again, glyphs);
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, again);
    check_superset (glyphs, again, "hb_ot_shape_glyphs_closure(repeat)");

    hb_set_destroy (again);
    hb_set_destroy (glyphs);
    hb_set_destroy (seed);
  }

  /* Route 3: actually apply GSUB through shaping with the same features. */
  if (flags & 8)
  {
    hb_buffer_t *b2 = hb_buffer_create ();
    hb_buffer_add_codepoints (b2, text, text_len, 0, text_len);
    hb_buffer_guess_segment_properties (b2);
    hb_shape (font, b2, features, num_features);
    hb_buffer_destroy (b2);
  }

  hb_buffer_destroy (buffer);
  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}