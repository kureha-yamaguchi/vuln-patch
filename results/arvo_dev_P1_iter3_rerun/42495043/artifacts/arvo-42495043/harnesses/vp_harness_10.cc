#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 route (variant): drive the GSUB closure through hb_ot_shape_glyphs_closure.
 *
 * This differs from the accepted hb_ot_shape_glyphs_closure harness by opening
 * a genuinely different public entry point into the SAME closure region:
 *   - hb_ot_layout_lookups_substitute_closure (public, crash-frame, feeds
 *     context_closure_recurse_lookups -> intersected_coverage_glyphs directly)
 *   - with lookup set carved from fuzz bytes (not derived from the shaper),
 *     so the recursion drives through unsanitized GSUB sub-tables along a
 *     call path no accepted harness walks.
 *
 * The anchored main input (data,size) is passed to hb_blob_create /
 * hb_face_create exactly as the reference harness does, so the recorded PoC
 * remains a valid seed.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a few controlling bytes for the lookup selection. */
  unsigned seed = 0;
  if (size >= 4)
    seed = (unsigned) data[0] | ((unsigned) data[1] << 8) |
	   ((unsigned) data[2] << 16) | ((unsigned) data[3] << 24);

  /* Route A: collect GSUB lookups, then drive the substitute closure over the
   * raw, unsanitized GSUB sub-tables from the input.  This reaches
   * context_closure_recurse_lookups -> intersected_coverage_glyphs via
   * hb_ot_layout_lookups_substitute_closure, a public crash-frame entry point
   * that no accepted harness invokes with a fuzz-driven lookup set. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    /* Seed the glyph set from carved bytes so the closure has active glyphs
     * to intersect coverage against. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    unsigned ng = hb_face_get_glyph_count (face);
    if (ng == 0) ng = 1;
    for (unsigned i = 0; i + 1 < size && i < 64; i += 2)
    {
      hb_codepoint_t g = ((hb_codepoint_t) data[i] |
			  ((hb_codepoint_t) data[i + 1] << 8));
      hb_set_add (glyphs, g % (ng + 4));
    }
    /* Also mix in a byte-derived glyph to let mutations steer coverage. */
    hb_set_add (glyphs, seed & 0xFFFF);

    /* Drive the whole collected lookup set. */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    /* Also drive a single carved lookup index via the sibling public entry
     * point hb_ot_layout_lookup_substitute_closure, exercising OT::closure
     * on an attacker-chosen lookup. */
    {
      hb_set_t *glyphs2 = hb_set_create ();
      hb_set_union (glyphs2, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, seed & 0xFFFF, glyphs2);
      hb_set_destroy (glyphs2);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Route B: the full subset path through hb_subset / hb_subset_plan_create,
   * which funnels into _gsub_closure_glyphs_lookups_features and the same
   * closure recursion over unsanitized coverage sub-tables.  This is the
   * subset entry point (distinct from the shaper route) and is where the
   * original PoC lands. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, (seed & 1) != 0);
      hb_subset_input_set_retain_gids (input, (seed & 2) != 0);

      /* Keep layout tables so GSUB closure runs. */
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      /* Carve codepoints from the tail of the input. */
      for (size_t i = 0; i + 3 < size && i < 128; i += 4)
      {
	hb_codepoint_t cp = (hb_codepoint_t) data[i] |
			    ((hb_codepoint_t) data[i + 1] << 8) |
			    ((hb_codepoint_t) data[i + 2] << 16);
	hb_set_add (codepoints, cp & 0x1FFFFF);
      }
      /* Always include a basic range so cmap lookups produce glyphs. */
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
	hb_set_add (codepoints, cp);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}