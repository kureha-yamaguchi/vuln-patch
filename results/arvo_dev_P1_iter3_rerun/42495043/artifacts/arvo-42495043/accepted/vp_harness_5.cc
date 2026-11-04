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
 * H5: OT::ChainContextFormat3::closure (sibling of ContextFormat3::closure).
 *
 * Root cause: the context/chain-context closure code trusts Coverage /
 * RangeRecord sub-table offsets and record counts read from the GSUB table
 * without re-validating them against the blob bounds during closure.  The
 * reported PoC crashes through ContextFormat3; the chain-context variant
 * (ChainContextFormat3) uses the SAME chain_context_closure_lookup helper with
 * backtrack / input / lookahead coverage offsets and makes the same
 * assumption that coverage sub-tables are in-bounds.
 *
 * Route taken here (distinct from the accepted harnesses which drive
 * hb_subset / hb_ot_shape_glyphs_closure / hb_ot_layout_lookup_substitute_closure):
 *
 *   1. Build a face from the fuzz bytes exactly like the reference harness
 *      (HB_MEMORY_MODE_READONLY blob, same bytes-to-API mapping so the PoC
 *      seed stays valid).
 *   2. Enumerate GSUB lookups via hb_ot_layout_collect_lookups, then drive
 *      EACH individual lookup through hb_ot_layout_lookup_substitute_closure
 *      (per-lookup closure) -- this walks every lookup sub-table, including
 *      ChainContext formats, through context_closure / chain_context_closure
 *      into intersected_coverage_glyphs.  Per-lookup iteration forces closure
 *      of chain-context lookups that the blanket plan path might short-circuit.
 *   3. Then drive the whole lookup set through
 *      hb_ot_layout_lookups_substitute_closure, re-entering the same region
 *      with a fuller glyph set.
 *
 * The caller carves a lookup-selector and seed glyphs from the tail of the
 * input so libFuzzer mutations can steer which lookup / which glyphs reach the
 * chain-context closure.  Fields are NOT clamped to safe values.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a handful of seed glyphs and a lookup selector from the tail. */
  hb_codepoint_t seeds[8];
  unsigned seed_count = 0;
  uint32_t lookup_selector = 0;

  if (size >= 4)
  {
    lookup_selector = (uint32_t) data[size - 1]
		    | ((uint32_t) data[size - 2] << 8)
		    | ((uint32_t) data[size - 3] << 16)
		    | ((uint32_t) data[size - 4] << 24);
  }

  {
    /* Grab up to 8 16-bit glyph ids from the tail of the buffer. */
    size_t avail = size;
    size_t i = 0;
    while (seed_count < 8 && avail >= 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[avail - 1]
		       | ((hb_codepoint_t) data[avail - 2] << 8);
      seeds[seed_count++] = g;
      avail -= 2;
      i++;
      (void) i;
    }
  }
  /* Always include notdef so closure has something to propagate. */
  if (seed_count == 0)
    seeds[seed_count++] = 0;

  /* Collect GSUB lookup indices. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				nullptr, nullptr, nullptr, lookups);

  /* ---- Route A: per-lookup closure -------------------------------------
   * Drive each individual GSUB lookup through the per-lookup closure entry
   * point.  This enters OT::closure / context_closure / chain_context_closure
   * for every lookup sub-table, so a malformed ChainContextFormat3 coverage
   * offset is dereferenced here just as the PoC's ContextFormat3 is.
   */
  {
    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &lookup_index) && guard++ < 4096)
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < seed_count; i++)
	hb_set_add (glyphs, seeds[i]);

      hb_ot_layout_lookup_substitute_closure (face,
					      (unsigned int) lookup_index,
					      glyphs);
      hb_set_destroy (glyphs);
    }
  }

  /* Also drive the fuzz-selected lookup index directly (not clamped), in case
   * it names a lookup the collect path omitted / reorders. */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs, seeds[i]);

    hb_ot_layout_lookup_substitute_closure (face,
					    (unsigned int) lookup_selector,
					    glyphs);
    hb_set_destroy (glyphs);
  }

  /* ---- Route B: whole-set closure --------------------------------------
   * Re-enter the region through the bulk closure over the whole lookup set.
   * This is the exact chain _gsub_closure_glyphs_lookups_features uses, but
   * reached directly with our carved glyph set rather than via the subset
   * plan.
   */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs, seeds[i]);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);

    /* And once more with no lookup filter (closes over all lookups). */
    hb_set_t *glyphs2 = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs2, seeds[i]);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs2);
    hb_set_destroy (glyphs2);
  }

  hb_set_destroy (lookups);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}