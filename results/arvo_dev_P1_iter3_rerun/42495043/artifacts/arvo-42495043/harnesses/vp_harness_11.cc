#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 route, re-approached through a DIFFERENT public entry point than any
 * accepted harness: drive the GSUB closure via the per-lookup public API
 * hb_ot_layout_lookup_substitute_closure() and the whole-table API
 * hb_ot_layout_lookups_substitute_closure(), iterating over the lookup
 * indices discovered with hb_ot_layout_collect_lookups().
 *
 * These run the same context_closure_recurse_lookups ->
 * intersected_coverage_glyphs -> RangeRecord::intersects chain over the
 * unsanitized GSUB sub-tables from the PoC, but reach it through
 * OT::closure (hb_ot_layout_lookup_substitute_closure) and a lookup-index
 * driven path rather than through the subset plan or the shaping closure.
 *
 * The (data,size) bytes are passed to hb_face_create unchanged, exactly as
 * the reference harness does, so the recorded PoC remains a valid seed.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Collect GSUB lookup indices through the public collect API. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				lookups);

  /* Seed glyph set from fuzz bytes so closure has real glyphs to work with. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  {
    unsigned int num_glyphs = hb_face_get_glyph_count (face);
    if (num_glyphs == 0) num_glyphs = 1;
    /* Carve some seed glyph ids directly from the input. */
    size_t take = size < 64 ? size : 64;
    for (size_t i = 0; i + 1 < take; i += 2)
    {
      unsigned int g = (unsigned int) data[i] | ((unsigned int) data[i + 1] << 8);
      hb_set_add (glyphs, g % (num_glyphs ? num_glyphs : 1));
      hb_set_add (glyphs, g);
    }
  }

  /* Route 1: per-lookup closure via the public single-lookup entry point.
   * This enters OT::closure / SubstLookup::dispatch for each collected
   * lookup index independently. */
  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
  {
    hb_set_t *per = hb_set_create ();
    hb_set_union (per, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, (unsigned int) li, per);
    hb_set_destroy (per);
  }

  /* Route 2: whole-set closure via the public multi-lookup entry point,
   * driving the same chain over all collected lookups at once. */
  {
    hb_set_t *all = hb_set_create ();
    hb_set_union (all, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, all);
    hb_set_destroy (all);
  }

  /* Route 3: closure over the entire GSUB (lookups == nullptr), which
   * iterates every lookup in the table regardless of collection results. */
  {
    hb_set_t *all = hb_set_create ();
    hb_set_union (all, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, all);
    hb_set_destroy (all);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}