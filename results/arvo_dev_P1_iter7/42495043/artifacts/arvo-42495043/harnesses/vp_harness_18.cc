#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

#include "hb-ot.h"

/*
 * Route H3: drive the GSUB closure machinery through the *shaping* entry
 * point hb_ot_shape_glyphs_closure() (shape-plan selected lookups, buffer
 * driven glyph seeding), then through the all-lookups branch of
 * hb_ot_layout_lookups_substitute_closure (lookups == nullptr), which the
 * subsetter never takes.  hb_subset() is deliberately NOT called, so the
 * unrelated GPOS/GSUB langsys pruning stage is never reached.
 *
 * The font bytes are passed verbatim (same blob/face construction as the
 * reference harness), so the recorded PoC remains a valid seed.
 */

static void
fill_default_text (hb_codepoint_t *text, unsigned *len)
{
  static const hb_codepoint_t def[] =
  {
    'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
    '3', '@', '_', '%', '&', ')', '*', '$', '!'
  };
  unsigned n = sizeof (def) / sizeof (def[0]);
  for (unsigned i = 0; i < n; i++) text[i] = def[i];
  *len = n;
}

static void
shape_closure (hb_font_t *font,
	       const hb_codepoint_t *text, unsigned text_len,
	       const hb_feature_t *features, unsigned num_features)
{
  hb_buffer_t *buffer = hb_buffer_create ();
  if (!buffer) return;

  for (unsigned i = 0; i < text_len; i++)
    hb_buffer_add (buffer, text[i], i);
  hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
  hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
  hb_buffer_guess_segment_properties (buffer);

  hb_set_t *glyphs = hb_set_create ();
  if (glyphs)
  {
    /* Seed the glyph set with the shaped glyphs then run GSUB closure.
     * This walks every GSUB lookup's closure(), driving the Context/
     * Coverage intersects machinery that reads RangeRecord/glyphArray. */
    hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_buffer_destroy (buffer);
}

static void
all_lookups_closure (hb_face_t *face,
		     const hb_codepoint_t *seed, unsigned seed_len)
{
  /* Directly exercise the lookups==nullptr branch of
   * hb_ot_layout_lookups_substitute_closure (iterate all GSUB lookups),
   * a route the subsetter (which always supplies a lookup set) never takes. */
  hb_set_t *glyphs = hb_set_create ();
  if (!glyphs) return;

  for (unsigned i = 0; i < seed_len; i++)
    hb_set_add (glyphs, seed[i]);

  hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

  hb_set_destroy (glyphs);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Build codepoints: fixed scaffold plus fuzzer-controlled tail glyphs so
   * the closure's parent_active_glyphs()/intersected sets are driven by the
   * input, not just a static alphabet. */
  hb_codepoint_t text[64];
  unsigned text_len = 0;
  fill_default_text (text, &text_len);

  /* Carve extra codepoints from the fuzz bytes (first bytes), kept full-range
   * so mutations can hit arbitrary glyph ids via the cmap. */
  unsigned extra = 0;
  while (text_len < 48 && (size_t) (extra * 2 + 2) <= size)
  {
    hb_codepoint_t cp = (hb_codepoint_t) data[extra * 2] |
			((hb_codepoint_t) data[extra * 2 + 1] << 8);
    text[text_len++] = cp;
    extra++;
    if (extra >= 8) break;
  }

  /* Route 1: shaping-driven GSUB closure. */
  hb_font_t *font = hb_font_create (face);
  if (font)
  {
    shape_closure (font, text, text_len, nullptr, 0);
    hb_font_destroy (font);
  }

  /* Route 2: all-lookups substitute closure (lookups == nullptr). */
  all_lookups_closure (face, text, text_len);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}