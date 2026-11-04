#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Seed initial glyph set: notdef, a small dense range of real glyphs,
 * plus fuzzer-chosen 16-bit glyph ids taken from the input tail (full range). */
static void
seed_glyphs (hb_set_t *glyphs, hb_face_t *face, const uint8_t *data, size_t size)
{
  hb_set_add (glyphs, 0);
  unsigned num_glyphs = hb_face_get_glyph_count (face);
  unsigned dense = num_glyphs < 512 ? num_glyphs : 512;
  if (dense)
    hb_set_add_range (glyphs, 0, dense - 1);

  if (size >= 32)
  {
    const uint8_t *p = data + size - 32;
    for (unsigned i = 0; i < 16; i++)
      hb_set_add (glyphs, ((unsigned) p[2 * i] << 8) | p[2 * i + 1]);
  }
}

static void
tryShapeClosure (hb_face_t *face, const uint8_t *data, size_t size)
{
  hb_font_t *font = hb_font_create (face);
  hb_buffer_t *buffer = hb_buffer_create ();

  uint32_t cps[16];
  unsigned n = 0;
  if (size >= 64)
  {
    const uint8_t *p = data + size - 64;
    for (unsigned i = 0; i < 16; i++)
    {
      uint32_t v = ((uint32_t) p[4 * i] << 24) | ((uint32_t) p[4 * i + 1] << 16) |
		   ((uint32_t) p[4 * i + 2] << 8) | (uint32_t) p[4 * i + 3];
      cps[n++] = v & 0x1FFFFF;
    }
  }
  else
  {
    const uint32_t def[] = {'A', 'B', 'C', 'f', 'i', 'l', '1', '@'};
    for (unsigned i = 0; i < sizeof (def) / sizeof (def[0]); i++)
      cps[n++] = def[i];
  }
  hb_buffer_add_utf32 (buffer, cps, (int) n, 0, (int) n);
  hb_buffer_guess_segment_properties (buffer);

  hb_feature_t feature;
  unsigned num_features = 0;
  if (size >= 68)
  {
    const uint8_t *p = data + size - 68;
    feature.tag = HB_TAG (p[0], p[1], p[2], p[3]);
    feature.value = 1;
    feature.start = 0;
    feature.end = (unsigned) -1;
    num_features = 1;
  }

  hb_set_t *glyphs = hb_set_create ();
  hb_ot_shape_glyphs_closure (font, buffer, num_features ? &feature : nullptr,
			      num_features, glyphs);
  hb_set_destroy (glyphs);

  hb_buffer_destroy (buffer);
  hb_font_destroy (font);
}

static void
trySubset (hb_face_t *face, const hb_codepoint_t text[], int text_length)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));
  for (int i = 0; i < text_length; i++)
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

  /* Route 1: direct GSUB closure over all lookups collected from the layout. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB, nullptr, nullptr, nullptr, lookups);
    hb_set_t *glyphs = hb_set_create ();
    seed_glyphs (glyphs, face, data, size);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Route 2: closure with lookups == nullptr (iterates every lookup index). */
  {
    hb_set_t *glyphs = hb_set_create ();
    seed_glyphs (glyphs, face, data, size);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route 3: single-lookup closure entry point, each lookup in isolation. */
  {
    unsigned count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
    if (count > 64) count = 64;
    for (unsigned i = 0; i < count; i++)
    {
      hb_set_t *glyphs = hb_set_create ();
      seed_glyphs (glyphs, face, data, size);
      hb_ot_layout_lookup_substitute_closure (face, i, glyphs);
      hb_set_destroy (glyphs);
    }
  }

  /* Route 4: shaping-driven closure (hb_ot_shape_glyphs_closure). */
  tryShapeClosure (face, data, size);

  /* Anchor: the subset route, same as the project's harness. */
  {
    const hb_codepoint_t text[] =
	{
	  'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	  '3', '@', '_', '%', '&', ')', '*', '$', '!'
	};
    trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t));
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}