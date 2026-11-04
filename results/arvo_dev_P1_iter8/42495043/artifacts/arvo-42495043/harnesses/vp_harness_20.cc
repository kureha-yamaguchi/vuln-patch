#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Route H1: drive GSUB context-closure directly via the public layout API,
 * reaching OT::context_closure_recurse_lookups / intersected_coverage_glyphs
 * over a GSUB whose context subtable may be Format1/2/3, WITHOUT going
 * through hb_subset's plan-pruning (prune_langsys / _gpos_closure_lookups_features)
 * and WITHOUT forcing allocation failures via alloc_state.
 *
 * We build the face directly from the fuzz bytes (same bytes->API mapping
 * as the reference harness: raw (data,size) -> hb_blob_create -> hb_face_create),
 * collect the real GSUB lookup indices present in the font, then invoke
 * hb_ot_layout_lookups_substitute_closure on a glyph set seeded from the
 * fuzzed bytes. This is a public entry point (not called by any accepted
 * harness) and it enters the context-closure region directly.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Keep allocations real: do NOT constrain alloc_state to force failures.
   * A generous value avoids the artificial allocation-failure wild SEGVs. */
  alloc_state = 0;

  if (size < 4)
    return 0;

  /* Same bytes->API mapping as the reference harness: pass (data,size)
   * straight to hb_blob_create as the sfnt payload. READONLY so we don't
   * take the writable-copy sanitize path that resized on alloc failure. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Collect the GSUB lookup indices that actually exist in this font.
   * This is the same set that _gsub_closure_glyphs_lookups_features would
   * use, but we drive the closure directly rather than through the subset
   * plan (so we never reach prune_langsys / the GPOS closure stage). */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				&lookups[0] == &lookups[0] ? lookups : lookups);

  /* Seed the glyph set to close over. Carve the seed glyphs from the tail
   * of the fuzz input so libFuzzer can steer which glyphs participate in
   * the closure (this drives which Coverage/RangeRecord entries are walked
   * by context_closure_recurse_lookups). */
  hb_set_t *glyphs = hb_set_create ();

  /* Always include .notdef, mirroring _populate_gids_to_retain. */
  hb_set_add (glyphs, 0);

  /* Pull up to 32 seed glyph ids from the fuzzer bytes. */
  {
    unsigned n = size / 2;
    if (n > 32) n = 32;
    for (unsigned i = 0; i < n; i++)
    {
      unsigned idx = i * 2;
      if (idx + 1 >= size) break;
      hb_codepoint_t g = (hb_codepoint_t) data[idx] | ((hb_codepoint_t) data[idx + 1] << 8);
      hb_set_add (glyphs, g);
    }
  }

  /* Drive the GSUB substitution closure over the collected lookups.
   * This walks SubstLookup::closure -> Context*/ /* ::closure ->
   * context_closure_lookup -> context_closure_recurse_lookups ->
   * intersected_coverage_glyphs -> RangeRecord::intersects, which is the
   * H1 region: a GSUB with a ContextSubst Format1/2/3 subtable whose
   * inputCount / Coverage offsets / LookupRecord.sequenceIndex are
   * fuzzer-owned reaches the same unvalidated-index assumption. */
  hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  /* Also exercise the "all lookups" path (lookups == nullptr) which walks
   * every GSUB lookup rather than only the collected ones; another way the
   * same context-closure machinery is entered. */
  {
    hb_set_t *glyphs2 = hb_set_create ();
    hb_set_add (glyphs2, 0);
    unsigned n = size / 2;
    if (n > 8) n = 8;
    for (unsigned i = 0; i < n; i++)
    {
      unsigned idx = i * 2;
      if (idx + 1 >= size) break;
      hb_codepoint_t g = (hb_codepoint_t) data[idx] | ((hb_codepoint_t) data[idx + 1] << 8);
      hb_set_add (glyphs2, g);
    }
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs2);
    hb_set_destroy (glyphs2);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}