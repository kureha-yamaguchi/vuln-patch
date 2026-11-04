#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H3: hb_ot_layout_lookups_substitute_closure  (shaping / layout closure path)
 *
 * Route distinct from the subset path: instead of hb_subset(), we drive the
 * GSUB closure directly through the public OT layout API:
 *   - hb_ot_layout_collect_lookups() to enumerate GSUB lookups,
 *   - hb_ot_layout_lookup_substitute_closure() per-lookup,
 *   - hb_ot_layout_lookups_substitute_closure() over the whole collected set,
 *   - hb_ot_shape_glyphs_closure() over the same tables with fuzz-carved text.
 *
 * All of these reach context_closure_recurse_lookups ->
 * intersected_coverage_glyphs -> RangeRecord::intersects -> the overflowing
 * BEInt read, but via the shaping / layout entry points rather than
 * hb_subset_plan_create, which the subset-focused fix may not harden.
 *
 * The main input (data,size) is passed to hb_blob_create/hb_face_create
 * exactly as the reference harness does, so the recorded PoC remains a valid
 * seed. A few trailing bytes are carved to control the seed glyph set and the
 * shaped text codepoints so the fuzzer can steer which lookups/coverage ranges
 * get walked.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- carve steering bytes from the tail (does not disturb PoC prefix) ---- */
  hb_codepoint_t seed_glyphs[8];
  unsigned seed_count = 0;
  hb_codepoint_t text_cps[8];
  unsigned text_count = 0;

  if (size >= 32)
  {
    const uint8_t *p = data + size - 32;
    for (unsigned i = 0; i < 8; i++)
    {
      uint16_t g = (uint16_t) (p[i * 2] | (p[i * 2 + 1] << 8));
      seed_glyphs[seed_count++] = g;
    }
    const uint8_t *q = data + size - 16;
    for (unsigned i = 0; i < 8; i++)
    {
      uint16_t c = (uint16_t) (q[i * 2] | (q[i * 2 + 1] << 8));
      /* keep in a plausible unicode range so cmap lookups can succeed */
      text_cps[text_count++] = 0x20u + (c & 0x7Fu);
    }
  }
  else
  {
    for (unsigned i = 0; i < 4; i++)
      seed_glyphs[seed_count++] = i;
    const hb_codepoint_t defaults[] = { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z' };
    for (unsigned i = 0; i < 8; i++)
      text_cps[text_count++] = defaults[i];
  }

  /* ---- Route 1: per-lookup substitute closure over the GSUB table ---- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    /* Drive each collected lookup individually through the single-lookup
     * closure entry point, which reaches OT::closure and the Context closure
     * drivers along a different call than the whole-set variant. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < seed_count; i++)
	hb_set_add (glyphs, seed_glyphs[i]);
      hb_set_add (glyphs, 0);
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
      hb_set_destroy (glyphs);
    }

    /* Route 2: whole-set substitute closure (the H3 anchor frame). */
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < seed_count; i++)
	hb_set_add (glyphs, seed_glyphs[i]);
      hb_set_add (glyphs, 0);
      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
      hb_set_destroy (glyphs);
    }

    /* Route 2b: closure over ALL lookups (lookups == nullptr branch). */
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < seed_count; i++)
	hb_set_add (glyphs, seed_glyphs[i]);
      hb_set_add (glyphs, 0);
      hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookups);
  }

  /* ---- Route 3: shaping glyphs closure (hb_ot_shape_glyphs_closure) ---- */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    for (unsigned i = 0; i < text_count; i++)
      hb_buffer_add (buffer, text_cps[i], i);

    hb_set_t *glyphs = hb_set_create ();
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);

    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}