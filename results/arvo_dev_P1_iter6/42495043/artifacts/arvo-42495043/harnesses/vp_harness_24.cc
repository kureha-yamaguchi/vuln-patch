#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3: hb_ot_layout_lookups_substitute_closure via the SHAPING closure path
 * (hb_ot_shape_glyphs_closure), NOT the subset path.
 *
 * Route distinct from accepted harnesses:
 *   - build an hb_font_t with hb_font_create (accepted harnesses may touch
 *     hb_font_create, but we drive it through hb_ot_shape_glyphs_closure, the
 *     shaping-closure public entry, feeding fuzzer-controlled text codepoints
 *     into GSUB substitute closure).
 *   - additionally exercise hb_ot_layout_lookup_substitute_closure per-lookup,
 *     and hb_ot_layout_lookups_substitute_closure over the whole lookup set,
 *     with a fuzzer-controlled seed glyph set so the closure walk enters
 *     ContextFormat3 / CoverageFormat2 RangeRecord iteration along a path
 *     the subset-focused fix may not harden.
 *
 * The main input (data,size) is passed to hb_blob_create / hb_face_create
 * exactly as the reference harness does, so the recorded PoC remains a valid
 * seed. The fuzzer also owns the shaped-text codepoints and the seed glyph
 * set carved from the tail of the input.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Carve fuzzer-controlled driving values from the tail. ---- */
  /* text codepoints for shaping closure */
  hb_codepoint_t text[8];
  memset (text, 0, sizeof (text));
  /* a seed glyph set for the direct closure entries */
  hb_codepoint_t seed_glyphs[8];
  memset (seed_glyphs, 0, sizeof (seed_glyphs));

  if (size >= sizeof (text) + sizeof (seed_glyphs))
  {
    memcpy (text, data + size - sizeof (text), sizeof (text));
    memcpy (seed_glyphs,
	    data + size - sizeof (text) - sizeof (seed_glyphs),
	    sizeof (seed_glyphs));
  }
  else
  {
    /* fall back to a fixed scaffold set of codepoints / glyph ids */
    for (unsigned i = 0; i < 8; i++)
    {
      text[i] = 'A' + i;
      seed_glyphs[i] = i;
    }
  }

  /* ----------------------------------------------------------------
   * Route 1: shaping closure (hb_ot_shape_glyphs_closure).
   * This drives GSUB substitute closure over fuzzer-controlled text,
   * reaching hb_ot_layout_lookups_substitute_closure from the shaping
   * side rather than the subset side.
   * ---------------------------------------------------------------- */
  {
    hb_font_t *font = hb_font_create (face);

    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    for (unsigned i = 0; i < 8; i++)
    {
      hb_codepoint_t cp = text[i];
      if (!cp) cp = 'A' + i;
      hb_buffer_add (buffer, cp, i);
    }

    hb_set_t *glyphs = hb_set_create ();
    /* prime with fuzzer-controlled glyph ids too */
    for (unsigned i = 0; i < 8; i++)
      hb_set_add (glyphs, seed_glyphs[i]);

    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);

    hb_set_destroy (glyphs);
    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  /* ----------------------------------------------------------------
   * Route 2: direct layout substitute closure over a fuzzer-seeded
   * glyph set, both the per-lookup and the whole-lookup-set entry.
   * These drive the same ContextFormat3/CoverageFormat2 closure walk
   * without going through hb_subset at all.
   * ---------------------------------------------------------------- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    /* per-lookup closure with a fuzzer-seeded glyph set */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li); )
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < 8; i++)
	hb_set_add (glyphs, seed_glyphs[i]);
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
      hb_set_destroy (glyphs);
    }

    /* whole-lookup-set closure */
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < 8; i++)
	hb_set_add (glyphs, seed_glyphs[i]);
      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}