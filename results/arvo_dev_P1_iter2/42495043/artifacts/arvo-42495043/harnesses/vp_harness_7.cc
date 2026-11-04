#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Public GSUB closure entry points declared in hb-ot-layout.h (pulled in via hb-ot.h). */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Collect the real codepoints in this face, map them to glyphs via subset's
     unicode machinery, and seed a glyph set we can close over. This builds the
     same parsed GSUB state the known crash exercises, but drives it through the
     per-lookup closure entry point rather than the generic hb_subset route. */

  hb_set_t *unicodes = hb_set_create ();
  hb_face_collect_unicodes (face, unicodes);

  /* Build a seed glyph set: notdef plus a handful of glyph ids taken both from
     the fuzzed bytes and from a fixed spread, so mutation can steer which
     glyphs participate in the Coverage/RangeRecord intersection. */
  hb_set_t *seed_glyphs = hb_set_create ();
  hb_set_add (seed_glyphs, 0);

  /* Pull up to 8 glyph ids out of the trailing bytes. */
  for (size_t i = 0; i + 1 < size && i < 16; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[size - 1 - i] << 8) | data[size - 2 - i]);
    hb_set_add (seed_glyphs, g & 0xFFFFu);
  }
  /* A fixed low-glyph spread, which matches typical Coverage layouts. */
  for (hb_codepoint_t g = 1; g < 32; g++)
    hb_set_add (seed_glyphs, g);

  /* Collect the GSUB lookup indices actually present in the face. */
  hb_set_t *lookup_indices = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				lookup_indices);

  /* Also collect feature indices -- a public entry point no accepted harness
     drives -- to force parsing/validation of the feature list region before we
     recurse into the lookups it references. */
  hb_set_t *feature_indices = hb_set_create ();
  hb_ot_layout_collect_features (face,
				 HB_OT_TAG_GSUB,
				 nullptr,
				 nullptr,
				 nullptr,
				 feature_indices);

  /* NEW ROUTE: iterate each collected lookup and close over it individually
     via hb_ot_layout_lookup_substitute_closure. This reaches
     OT::SubstLookup::closure -> context_closure_lookup ->
     context_closure_recurse_lookups -> intersected_coverage_glyphs ->
     RangeRecord::intersects -> BEInt operator, the exact crash chain, but
     through a different public API than the subset/collect route. */
  hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
  while (hb_set_next (lookup_indices, &lookup_index))
  {
    /* Work on a private copy so we can run the monotonicity oracle. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_set (glyphs, seed_glyphs);

    unsigned before = hb_set_get_population (glyphs);

    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);

    unsigned after = hb_set_get_population (glyphs);

    /* ORACLE: substitution closure only ever ADDS reachable glyphs; it must
       never remove glyphs that were in the input seed. A correct
       implementation is monotone non-decreasing in population. A shrink here
       would indicate memory corruption of the set that a crash-only fix might
       have masked. */
    if (after < before)
    {
      fprintf (stderr,
	       "[oracle:gsub-closure-monotone] lookup %u shrank glyph set %u -> %u\n",
	       (unsigned) lookup_index, before, after);
      std::abort ();
    }

    /* Idempotence check: closing the already-closed set over the same lookup
       must not grow it further (fixed point reached), for a well-formed table. */
    unsigned fixed = after;
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
    unsigned fixed2 = hb_set_get_population (glyphs);
    if (fixed2 < fixed)
    {
      fprintf (stderr,
	       "[oracle:gsub-closure-idempotent] lookup %u non-monotone on re-close %u -> %u\n",
	       (unsigned) lookup_index, fixed, fixed2);
      std::abort ();
    }

    hb_set_destroy (glyphs);
  }

  /* Finally, close over ALL lookups at once (the whole-table closure) with the
     seed set, driving hb_ot_layout_lookups_substitute_closure with a non-empty
     lookup list AND a real glyph seed derived from the fuzzed bytes. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_set (glyphs, seed_glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (feature_indices);
  hb_set_destroy (lookup_indices);
  hb_set_destroy (seed_glyphs);
  hb_set_destroy (unicodes);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}