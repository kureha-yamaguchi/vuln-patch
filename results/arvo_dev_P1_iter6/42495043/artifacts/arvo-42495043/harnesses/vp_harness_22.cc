#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* H3: drive the GSUB closure region through the SHAPING path
 * (hb_ot_shape_glyphs_closure) and the per-lookup substitute-closure
 * entry points, instead of the subset path.  Same malformed GSUB tables
 * named by the crash report, reached via public shaping/layout closure
 * APIs that no accepted harness exercises. */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8) return 0;

  /* The fuzzer owns the font bytes (the PoC seeds the GSUB coverage/range
   * fields directly).  Build a face straight from (data,size) with the
   * reference harness's byte->API mapping so the recorded PoC stays valid. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  hb_font_t *font = hb_font_create (face);

  /* Carve the shaping text / closure codepoints from the fuzz bytes so the
   * mutator controls which glyphs enter the closure walk.  Use the trailing
   * bytes (mirrors the reference harness's text_from_data carve). */
  hb_codepoint_t text[16];
  unsigned n_text = 0;
  {
    const uint8_t *p = data;
    size_t avail = size;
    /* Take up to 16 codepoints from the first bytes (2 bytes each). */
    for (unsigned i = 0; i < 16 && avail >= 2; i++)
    {
      hb_codepoint_t cp = (hb_codepoint_t) ((p[0] << 8) | p[1]);
      if (cp == 0) cp = 'A' + (i & 15);
      text[n_text++] = cp;
      p += 2;
      avail -= 2;
    }
  }
  if (n_text == 0)
  {
    static const hb_codepoint_t fallback[] =
      { 'A','B','C','D','E','X','Y','Z','1','2','3' };
    for (unsigned i = 0; i < sizeof (fallback)/sizeof (fallback[0]); i++)
      text[n_text++] = fallback[i];
  }

  /* ---- ROUTE 1: shaping closure (hb_ot_shape_glyphs_closure) ----
   * Builds a buffer of the fuzzed codepoints and drives the GSUB
   * substitute closure through the shaping entry point. */
  {
    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    for (unsigned i = 0; i < n_text; i++)
      hb_buffer_add (buffer, text[i], i);

    hb_set_t *glyphs = hb_set_create ();
    /* This walks the same GSUB ContextFormat3 / Coverage / RangeRecord
     * closure region as the recorded PoC, but via the shaping path. */
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);

    hb_buffer_destroy (buffer);
  }

  /* ---- ROUTE 2: per-lookup substitute closure ----
   * Collect GSUB lookups and drive the closure one lookup at a time via
   * hb_ot_layout_lookup_substitute_closure.  This reaches OT::closure /
   * intersected_coverage_glyphs through a different driver than the subset
   * loop, with the glyph seed carved from the fuzz text. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *seed = hb_set_create ();
    for (unsigned i = 0; i < n_text; i++)
      hb_set_add (seed, text[i] & 0xFFFFu);
    hb_set_add (seed, 0); /* .notdef */

    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &lookup_index) && guard++ < 256)
    {
      hb_set_t *glyphs = hb_set_create ();
      hb_set_union (glyphs, seed);
      /* Single-lookup entry point: drives OT::SubstLookup::closure over the
       * malformed coverage/range arrays for exactly this lookup index. */
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
      hb_set_destroy (glyphs);
    }

    hb_set_destroy (seed);
    hb_set_destroy (lookups);
  }

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}