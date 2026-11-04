#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive the GSUB closure through hb_ot_shape_glyphs_closure, the second
 * public caller of hb_ot_layout_lookups_substitute_closure. The same
 * context_closure_recurse_lookups -> intersected_coverage_glyphs chain runs
 * over the unsanitized Coverage/RangeRecord sub-tables, but via the shaping
 * closure entry point rather than the subset plan.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Anchor: exact same bytes-to-API mapping as the reference harness. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);
  hb_font_t *font = hb_font_create (face);

  /*
   * Carve the glyph-seed codepoints and feature tag directly from the fuzz
   * bytes so libFuzzer controls which glyphs enter the closure (and thus which
   * coverage/RangeRecord sub-tables get intersected). Do NOT clamp them.
   */
  uint32_t text[32];
  unsigned text_len = 0;

  if (size >= 4)
  {
    /* number of codepoints requested, driven from the tail of the input */
    unsigned want = data[size - 1] & 0x1f; /* 0..31 */
    if (want == 0) want = 1;

    for (unsigned i = 0; i < want && i < 32; i++)
    {
      unsigned base = (i * 4) % size;
      uint32_t cp = 0;
      for (unsigned b = 0; b < 4; b++)
	cp = (cp << 8) | data[(base + b) % size];
      text[text_len++] = cp;
    }
  }
  else
  {
    text[text_len++] = 'A';
  }

  hb_buffer_t *buffer = hb_buffer_create ();
  hb_buffer_add_utf32 (buffer, text, (int) text_len, 0, (int) text_len);
  hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
  hb_buffer_guess_segment_properties (buffer);

  /* Carve a feature tag + value from the fuzz bytes to vary the closure. */
  hb_feature_t feature;
  const hb_feature_t *features = nullptr;
  unsigned num_features = 0;
  if (size >= 8)
  {
    feature.tag = HB_TAG (data[0] ? data[0] : 'l',
			  data[1] ? data[1] : 'i',
			  data[2] ? data[2] : 'g',
			  data[3] ? data[3] : 'a');
    feature.value = data[4];
    feature.start = HB_FEATURE_GLOBAL_START;
    feature.end = HB_FEATURE_GLOBAL_END;
    features = &feature;
    num_features = 1;
  }

  /* NEW ROUTE: hb_ot_shape_glyphs_closure -> GSUB closure over raw tables. */
  hb_set_t *glyphs = hb_set_create ();
  hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);
  hb_set_destroy (glyphs);

  hb_buffer_destroy (buffer);
  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}