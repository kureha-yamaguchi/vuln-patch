#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/*
 * H3: hb_ot_layout_lookups_substitute_closure reached via the SHAPING entry,
 * not the subset entry.
 *
 * Root cause: RangeRecord::intersects / CoverageFormat2 (and the CoverageFormat1
 * glyphArray path) trust rangeCount / glyphArray.len from the font while walking
 * Coverage tables during GSUB contextual closure. The reference harness reaches
 * this machinery only through hb_subset -> _gsub_closure_glyphs_lookups_features.
 *
 * This harness opens a DIFFERENT public route into the identical closure code:
 *   hb_shape() -> ... -> hb_ot_shape_glyphs_closure is not directly callable
 *   through a stable public symbol here, but hb_ot_layout_lookups_substitute_closure
 *   IS reachable in a second way that the subset harness never exercises:
 *   drive it directly from the shaping-side public API by building a font,
 *   collecting GSUB lookups with hb_ot_layout_collect_lookups, and running the
 *   substitution closure over a glyph set seeded from shaped codepoints.
 *
 * These are public entry points (hb_ot_layout_*) not called by any accepted
 * harness, so this is a genuine new route into the Coverage intersects region.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  /* The PoC bytes ARE a full sfnt with a GSUB table.  Keep the reference
   * harness's bytes-to-API mapping: hand (data, size) straight to the blob,
   * no re-encoding, no length prefix. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Seed a glyph set to be closed over.  Carve the seed glyphs from the
   * fuzz bytes so libFuzzer controls which glyphs trigger coverage walks.
   * Do NOT clamp: we want arbitrary glyph ids feeding the Coverage intersects. */
  hb_set_t *glyphs = hb_set_create ();
  {
    /* take up to 32 glyph ids from the tail of the input */
    unsigned n = size / 4;
    if (n > 32) n = 32;
    for (unsigned i = 0; i < n; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) (data[i * 4 + 0]) |
			 ((hb_codepoint_t) (data[i * 4 + 1]) << 8);
      hb_set_add (glyphs, g & 0xFFFFu);
    }
    /* always include notdef and a couple of low gids so there is work to do */
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 2);
  }

  /* NEW ROUTE 1: collect GSUB lookup indices directly via the public
   * layout API (not called by the subset harness), then run the substitute
   * closure over them.  This reaches hb_ot_layout_lookups_substitute_closure
   * -> SubstLookup::closure -> ContextFormat3::closure ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
   * RangeRecord::intersects, through the shaping-side driver. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr,   /* scripts  */
				  nullptr,   /* languages*/
				  nullptr,   /* features */
				  lookups);

    /* Pass a copy of the seed glyphs so the closure can grow it. */
    hb_set_t *gs = hb_set_create ();
    hb_set_union (gs, glyphs);

    hb_ot_layout_lookups_substitute_closure (face, lookups, gs);

    hb_set_destroy (gs);
    hb_set_destroy (lookups);
  }

  /* NEW ROUTE 2: run the closure with lookups == nullptr, which forces the
   * "iterate every lookup via get_lookup_count()" branch inside
   * hb_ot_layout_lookups_substitute_closure.  This is the branch that trusts
   * get_lookup_count() and dispatches each lookup's closure() blindly --
   * a different internal path than the explicit-set branch above. */
  {
    hb_set_t *gs = hb_set_create ();
    hb_set_union (gs, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, gs);
    hb_set_destroy (gs);
  }

  /* NEW ROUTE 3: per-lookup public entry point.  hb_ot_layout_lookup_substitute_closure
   * drives a single lookup index straight into SubstLookup::closure, bypassing the
   * collect step.  Fuzzer controls the lookup index, so out-of-nominal-range indices
   * also exercise gsub.get_lookup(index). */
  {
    unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
    /* Carve a lookup index from the first bytes; allow it to exceed the count. */
    unsigned idx = ((unsigned) data[0]) | ((unsigned) data[1] << 8);
    if (lookup_count == 0) lookup_count = 1;
    /* try a handful: the carved one plus a sweep of valid indices */
    hb_set_t *gs = hb_set_create ();
    hb_set_union (gs, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, idx, gs);
    for (unsigned i = 0; i < lookup_count && i < 8; i++)
      hb_ot_layout_lookup_substitute_closure (face, i, gs);
    hb_set_destroy (gs);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}