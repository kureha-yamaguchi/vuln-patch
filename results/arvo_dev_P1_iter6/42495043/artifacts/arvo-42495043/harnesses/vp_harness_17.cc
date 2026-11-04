#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Anchor: construct the face exactly like the reference harness so the
   * recorded PoC remains a valid seed (same bytes-to-API mapping). */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a seed glyph set from the tail of the fuzz bytes. The fuzzer owns
   * which glyphs go in; do not clamp -- let out-of-range/arbitrary glyph ids
   * drive the closure's RangeRecord/Coverage intersection. */
  hb_set_t *seed = hb_set_create ();
  {
    /* Always include .notdef plus a few low glyphs so lookups activate. */
    hb_set_add (seed, 0);
    hb_set_add (seed, 1);
    hb_set_add (seed, 2);
    hb_set_add (seed, 3);

    /* Pull up to 32 glyph ids (uint16 each) from the input tail. */
    size_t take = size;
    if (take > 64) take = 64;
    const uint8_t *p = data + (size - take);
    for (size_t i = 0; i + 1 < take; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((p[i] << 8) | p[i + 1]);
      hb_set_add (seed, g);
    }
  }

  /* NEW ROUTE: collect the GSUB lookups, then drive each lookup individually
   * through hb_ot_layout_lookup_substitute_closure. This single-lookup public
   * entry point is not exercised as a per-lookup driver by the accepted set;
   * it reaches OT::SubstLookup::dispatch<hb_closure_context_t> -> Context ->
   * ContextFormat3::closure -> context_closure_lookup -> the overflowing
   * RangeRecord read, along a per-lookup driving order distinct from the
   * subset-path / all-lookups-at-once path. */
  hb_set_t *lookup_indices = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				nullptr, nullptr, nullptr,
				lookup_indices);

  /* Side A: accumulate closure lookup-by-lookup. */
  hb_set_t *glyphs_per_lookup = hb_set_create ();
  hb_set_union (glyphs_per_lookup, seed);
  {
    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookup_indices, &li))
    {
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs_per_lookup);
    }
  }

  /* Side B: run the aggregate substitute closure over the same lookup set,
   * starting from the same seed. This is a different internal driver
   * (hb_ot_layout_lookups_substitute_closure) over the identical tables. */
  hb_set_t *glyphs_all = hb_set_create ();
  hb_set_union (glyphs_all, seed);
  hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs_all);

  /* METAMORPHIC ORACLE: the aggregate substitute closure iterates all the
   * selected lookups to a fixed point. Running each lookup once by hand is a
   * single (non-fixed-point) pass, so its result must be a SUBSET of the
   * aggregate closure for any correct implementation: every glyph reachable
   * by a single pass over each lookup is trivially reachable by the
   * fixed-point aggregate over the same lookups and seed. A violation means
   * the two closure drivers disagree on reachability -- evidence that one of
   * the paths mis-reads the (same) unsanitized Coverage/RangeRecord arrays. */
  {
    hb_codepoint_t g = HB_SET_VALUE_INVALID;
    while (hb_set_next (glyphs_per_lookup, &g))
    {
      if (!hb_set_has (glyphs_all, g))
      {
	fprintf (stderr,
		 "[oracle:closure-subset] glyph %u reachable per-lookup "
		 "but absent from aggregate substitute closure\n",
		 (unsigned) g);
	std::abort ();
      }
    }
  }

  hb_set_destroy (glyphs_all);
  hb_set_destroy (glyphs_per_lookup);
  hb_set_destroy (lookup_indices);
  hb_set_destroy (seed);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}