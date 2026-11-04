#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3: hb_ot_layout_lookups_substitute_closure (shaping-closure route)
 *
 * Route-in: build an hb_face from the PoC bytes (same mapping as the
 * reference harness), create a font + buffer with text that activates
 * GSUB lookups, and drive OT::ContextFormat3::closure through the
 * SHAPING closure path (hb_ot_shape_glyphs_closure) and the direct
 * hb_ot_layout_lookups_substitute_closure entry point.
 *
 * This reaches the RangeRecord/Coverage intersects/intersected_coverage
 * walk via a path the subset-focused fix may not harden.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- Route 1: direct substitute-closure entry over collected lookups --- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr,
				  nullptr,
				  nullptr,
				  lookups);

    hb_set_t *glyphs = hb_set_create ();

    /* Seed the glyph set from fuzz-controlled codepoints so the closure
     * has active glyphs to intersect Coverage/RangeRecord against. */
    unsigned carve = size < 32 ? size : 32;
    for (unsigned i = 0; i + 1 < carve; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
      hb_set_add (glyphs, g);
    }
    hb_set_add (glyphs, 0);

    /* Drive the whole lookup set, then individual lookups. */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
    {
      hb_set_t *g2 = hb_set_create ();
      hb_set_add (g2, 0);
      /* also seed from the lookup index low byte */
      hb_set_add (g2, (hb_codepoint_t) (li & 0xFFFF));
      hb_ot_layout_lookup_substitute_closure (face, li, g2);
      hb_set_destroy (g2);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* --- Route 2: shaping closure path (hb_ot_shape_glyphs_closure) --- */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    /* Fuzz-controlled text: carve codepoints from the tail of the input so
     * libFuzzer can vary which glyphs enter the closure. */
    unsigned n = 0;
    for (unsigned i = 0; i + 1 < size && n < 64; i += 2, ++n)
    {
      hb_codepoint_t cp = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
      if (cp == 0) cp = 'A';
      hb_buffer_add (buffer, cp, n);
    }
    /* Always provide a few stable codepoints as well. */
    static const hb_codepoint_t base[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2' };
    for (unsigned i = 0; i < sizeof (base) / sizeof (base[0]); ++i)
      hb_buffer_add (buffer, base[i], n++);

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