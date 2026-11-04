#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H8 variant — open a NEW route into the GSUB closure region.
 *
 * The anchor PoC drives the overflow through hb_subset()/hb_subset_plan_create's
 * internal _gsub_closure_glyphs_lookups_features path.  That route (and its
 * resulting crash signature) is already covered by the existing set.
 *
 * This harness drives the SAME parsed GSUB state through a DIFFERENT public
 * entry point that no accepted harness exercises along this route:
 * hb_ot_layout_lookup_substitute_closure() — the per-lookup closure driver in
 * src/hb-ot-layout.cc.  It reaches OT::SubstLookup::dispatch<hb_closure_context_t>
 * -> ContextFormat3::closure -> context_closure_lookup ->
 * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects -> BEInt operator — the exact crash frames — but
 * without going through the subset plan machinery, so it opens a distinct route
 * into the region and can surface a sibling fault the subset-focused path hides.
 *
 * We call the single-lookup variant (hb_ot_layout_lookup_substitute_closure)
 * directly over an attacker-controlled lookup index carved from the fuzz bytes,
 * and we seed the glyph set from the fuzz bytes too, so the closure walk starts
 * inside the right dialect.  The face is built exactly as the reference harness
 * builds it (whole body from (data,size)), keeping the recorded PoC a valid seed.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve controlling fields explicitly, full range exposed to the fuzzer. */
  unsigned lookup_index = (unsigned) ((data[0] << 8) | data[1]);

  /* Seed glyph set from the tail bytes so the closure walk has active glyphs. */
  hb_set_t *glyphs = hb_set_create ();
  {
    unsigned n = (unsigned) (size & 0x3f);
    if (n == 0) n = 8;
    for (unsigned i = 0; i < n; i++)
    {
      hb_codepoint_t g =
	(hb_codepoint_t) ((data[(2 + i) % size] << 8) | data[(3 + i) % size]);
      hb_set_add (glyphs, g & 0xFFFFu);
    }
    hb_set_add (glyphs, 0);
  }

  /* Route 1: collect the real GSUB lookup indices and drive the per-lookup
   * substitute closure over each one.  This is a distinct public entry point
   * (hb_ot_layout_lookup_substitute_closure) that no accepted harness calls. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &li) && guard++ < 4096)
    {
      hb_set_t *out = hb_set_create ();
      hb_set_union (out, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, (unsigned) li, out);
      hb_set_destroy (out);
    }

    hb_set_destroy (lookups);
  }

  /* Route 2: also drive the carved (possibly out-of-range) lookup index
   * directly, giving the fuzzer explicit control over which lookup subtable
   * the closure driver dispatches into. */
  {
    hb_set_t *out = hb_set_create ();
    hb_set_union (out, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, out);
    hb_set_destroy (out);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}