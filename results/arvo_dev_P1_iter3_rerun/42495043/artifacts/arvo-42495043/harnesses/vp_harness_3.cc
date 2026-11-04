#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H4 harness: OT::context_closure_recurse_lookups
 *
 * Root cause: the context closure path trusts Coverage/RangeRecord/LookupRecord
 * counts (inputCount, lookupCount, glyphArray.len, rangeCount) read from the
 * GSUB table without re-validating them against the sanitized blob during
 * closure. context_closure_recurse_lookups indexes input[seqIndex-1] and
 * lookupRecord[i] using counts trusted from the sub-table, so an inflated count
 * reads off the heap buffer before/while calling intersected_glyphs_func.
 *
 * Route: drive the fuzzed GSUB table bytes through hb_subset() with GSUB layout
 * closure ENABLED (do not drop GSUB/GPOS/GDEF), so hb_subset_plan_create ->
 * _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features ->
 * hb_ot_layout_lookups_substitute_closure drives the closure dispatch into
 * context_closure_lookup / context_closure_recurse_lookups.
 *
 * Unlike the reference harness (which calls hb_subset generically), this one
 * ALSO drives the same bytes through hb_ot_layout_lookups_substitute_closure
 * directly via a seeded glyph set, and varies the retained-codepoint set so the
 * closure is forced to recurse through many lookup indices. We carve the subset
 * options and seed glyphs from the fuzz bytes (unclamped) rather than using a
 * fixed flag byte.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  /* Carve control bytes from the FRONT so the PoC tail (which is where the
   * reference harness reads its text/flags) stays intact as a valid seed. */
  uint8_t opt = data[0];
  /* carve a seed codepoint range from the next bytes (unclamped: full range) */
  hb_codepoint_t seed_lo = (hb_codepoint_t) ((data[1] << 8) | data[2]);
  unsigned seed_span = (unsigned) data[3];

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Route 1: subset with GSUB layout closure ENABLED ----
   * This is the direct path into _gsub_closure_glyphs_lookups_features ->
   * hb_ot_layout_lookups_substitute_closure -> context_closure_recurse_lookups.
   */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      bool drop_hints  = opt & (1 << 0);
      bool retain_gids = opt & (1 << 1);

      hb_subset_input_set_drop_hints (input, drop_hints);
      hb_subset_input_set_retain_gids (input, retain_gids);

      /* Keep layout tables so GSUB closure runs during subset. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      /* Seed a broad unicode set so many glyphs/lookups are retained,
       * forcing the closure to recurse through context lookups whose
       * inputCount/lookupCount fields are driven by the fuzzed bytes. */
      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      hb_set_add (codepoints, seed_lo);
      for (unsigned i = 0; i <= seed_span && i < 256; i++)
	hb_set_add (codepoints, (hb_codepoint_t) (seed_lo + i));
      /* ASCII baseline so cmap mapping produces real gids */
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
	hb_set_add (codepoints, cp);
      for (hb_codepoint_t cp = '0'; cp <= '9'; cp++)
	hb_set_add (codepoints, cp);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);

      hb_subset_input_destroy (input);
    }
  }

  /* ---- Route 2: directly drive the closure entry the subset path funnels
   * through, with a fuzz-seeded glyph set. This reaches the same
   * context_closure_recurse_lookups chain without the full subset plan, giving
   * the counts a different (fuzz-controlled) starting glyph set to recurse on. */
  {
    hb_set_t *glyphs = hb_set_create ();

    /* Seed the "glyphs to retain" set directly with glyph ids carved from the
     * fuzz input, exercising the closure's per-glyph recursion. */
    hb_set_add (glyphs, 0); /* .notdef */
    for (unsigned i = 0; i <= seed_span && i < 512; i++)
      hb_set_add (glyphs, (hb_codepoint_t) ((seed_lo + i) & 0xFFFFu));

    /* lookups == nullptr -> iterate every GSUB lookup, maximising the chance
     * of hitting the context/chain-context formats whose trusted counts drive
     * context_closure_recurse_lookups. */
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (glyphs);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}