#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Public layout-closure entry points that live in the same GSUB closure /
 * RangeRecord / Coverage region as the recorded crash, but are NOT reached
 * through the hb_subset_plan path that earlier harnesses already walked.
 *
 *   hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs)
 *   hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs)
 *   hb_ot_layout_collect_features (...)
 *
 * These drive OT::SubstLookup::dispatch<hb_closure_context_t> ->
 * Context/ContextFormat3::closure -> context_closure_lookup ->
 * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects -> the overflowing BEInt read, without any
 * subset plan or glyf/cmap machinery in between.
 */

extern "C" int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Build the face straight from the fuzz bytes, exactly like the reference
   * harness so the recorded PoC remains a valid seed for this entry. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Seed the closure glyph set.  Carve starting glyph ids from the tail of
   * the fuzz bytes so libFuzzer can steer which glyphs enter the closure
   * (and therefore which Coverage/RangeRecord entries get intersected). */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  {
    size_t n = size;
    /* Use the last up-to-32 bytes as a stream of 16-bit glyph ids. */
    size_t take = n > 64 ? 64 : n;
    for (size_t i = 0; i + 1 < take; i += 2)
    {
      const uint8_t *p = data + (n - take) + i;
      hb_codepoint_t g = (hb_codepoint_t) ((p[0] << 8) | p[1]);
      hb_set_add (glyphs, g);
    }
  }

  /* Route 1: collect GSUB lookup indices, then run the whole-set
   * substitute closure over them.  This exercises
   * hb_ot_layout_lookups_substitute_closure directly from the shaping/layout
   * side (not via _gsub_closure_glyphs_lookups_features / subset plan). */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				lookups);

  /* Drive the per-lookup public entry point first: one call per collected
   * lookup index.  This reaches OT::closure / Context closure for each GSUB
   * subtable individually, a call path distinct from the batched driver. */
  {
    hb_set_t *per = hb_set_create ();
    hb_set_add (per, 0);
    hb_codepoint_t lk = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &lk) && guard++ < 4096)
    {
      hb_ot_layout_lookup_substitute_closure (face, lk, per);
    }
    hb_set_destroy (per);
  }

  /* Then the batched driver over the same collected lookups and the
   * fuzz-seeded glyph set. */
  hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  /* Route 2: run the whole-table substitute closure with lookups==nullptr,
   * which iterates every GSUB lookup regardless of feature pruning -- a
   * different coverage of the same RangeRecord/Coverage iteration. */
  {
    hb_set_t *all = hb_set_create ();
    hb_set_add (all, 0);
    {
      size_t take = size > 32 ? 32 : size;
      for (size_t i = 0; i + 1 < take; i += 2)
      {
	hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
	hb_set_add (all, g);
      }
    }
    hb_ot_layout_lookups_substitute_closure (face, nullptr, all);
    hb_set_destroy (all);
  }

  hb_set_destroy (lookups);
  hb_set_destroy (glyphs);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}