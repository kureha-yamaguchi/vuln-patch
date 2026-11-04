#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

#define GSUB_TAG HB_TAG ('G', 'S', 'U', 'B')

/* New route, run BEFORE the subset anchor: walk every GSUB lookup through
 * the collect-glyphs dispatcher. This parses the same Context/ChainContext
 * subtables and Coverage (Format1/Format2 RangeRecord) tables, but from a
 * different entry point than the closure. The glyphs it finds then seed the
 * subset closure. */
static void
collectGsub (hb_face_t *face, hb_set_t *seed_glyphs)
{
  unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, GSUB_TAG);
  if (lookup_count > 64) lookup_count = 64;

  hb_set_t *before = hb_set_create ();
  hb_set_t *in     = hb_set_create ();
  hb_set_t *after  = hb_set_create ();
  hb_set_t *out    = hb_set_create ();

  /* Give each class/coverage callback something to intersect with. */
  for (hb_codepoint_t g = 0; g < 70; g++)
  {
    hb_set_add (in, g);
    hb_set_add (seed_glyphs, g);
  }

  for (unsigned i = 0; i < lookup_count; i++)
  {
    hb_set_clear (before);
    hb_set_clear (after);
    hb_set_clear (out);

    hb_ot_layout_lookup_collect_glyphs (face, GSUB_TAG, i,
                                        before, in, after, out);

    /* Fold any produced glyphs back into the seed so the subsequent
     * substitute-closure walks over a richer glyph set, exercising the
     * intersected_coverage_glyphs / RangeRecord::intersects path with
     * non-empty intersections. */
    hb_set_union (seed_glyphs, out);
  }

  hb_set_destroy (before);
  hb_set_destroy (in);
  hb_set_destroy (after);
  hb_set_destroy (out);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  /* Anchor: pass the raw fuzz bytes to the face exactly as the reference
   * harness does (no re-encoding, no length prefix). The PoC seed therefore
   * remains valid: its GSUB bytes (ContextFormat3 -> CoverageFormat2 with an
   * attacker-controlled RangeRecord count) flow straight through. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* NEW ROUTE: drive the GSUB lookup subtables through the collect-glyphs
   * dispatcher before touching the subset path. This reaches the same
   * Context/Coverage parsing region via hb_ot_layout_lookup_collect_glyphs,
   * a public entry point no accepted harness calls. */
  hb_set_t *seed_glyphs = hb_set_create ();
  collectGsub (face, seed_glyphs);

  /* ANCHOR (H1): run the subset closure, which reaches
   * _gsub_closure_glyphs_lookups_features ->
   * hb_ot_layout_lookups_substitute_closure -> ContextFormat3::closure ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
   * RangeRecord::intersects -> BEInt operator. We keep GSUB undropped so
   * close_over_gsub is true. */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* Carve option flags from the fuzz bytes - do NOT clamp to "safe". */
    uint8_t flags = data[0];
    hb_subset_input_set_drop_hints (input, flags & 1);
    hb_subset_input_set_retain_gids (input, (flags >> 1) & 1);

    /* Keep layout tables so the GSUB closure runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input), GSUB_TAG);
    hb_set_del (hb_subset_input_drop_tables_set (input),
                HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input),
                HB_TAG ('G', 'D', 'E', 'F'));

    /* Feed the glyphs discovered by the collect-glyphs route into the
     * subset's glyph set so the closure starts from a controlled,
     * non-trivial active-glyph population. */
    hb_set_t *gids = hb_subset_input_glyph_set (input);
    hb_set_union (gids, seed_glyphs);

    /* Also add some codepoints so cmap closure produces glyphs. */
    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
      hb_set_add (codepoints, cp);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);

    hb_subset_input_destroy (input);
  }

  hb_set_destroy (seed_glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}