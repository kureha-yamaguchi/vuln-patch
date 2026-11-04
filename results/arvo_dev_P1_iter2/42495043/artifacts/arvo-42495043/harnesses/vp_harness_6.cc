#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/*
 * Sibling-route harness for the GSUB contextual-closure heap-buffer-overflow
 * (BEInt<unsigned short,2>::operator unsigned short via
 *  OT::RangeRecord::intersects / CoverageFormat2::intersected_coverage_glyphs,
 *  reached from context_closure_recurse_lookups during GSUB closure).
 *
 * The accepted harnesses drive the overflow mostly through the full
 * hb_subset() path (hb_subset_plan_create -> _populate_gids_to_retain ->
 * _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure).
 *
 * This harness takes a DIFFERENT, more direct public route into the same
 * region: hb_ot_layout_lookup_substitute_closure() per-lookup, driving each
 * GSUB lookup's closure() individually with an attacker-controlled glyph set.
 * This reaches OT::closure / context_closure_lookup /
 * context_closure_recurse_lookups without going through subset planning, and
 * exercises the single-lookup entry point
 * hb_ot_layout_lookup_substitute_closure which no accepted harness calls.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Collect all GSUB lookup indices via the public layout API. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				lookups);

  /* Seed a glyph set from the tail of the fuzz input (same bytes-to-glyphs
   * spirit as the reference harness), plus a few default glyphs. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  for (hb_codepoint_t g = 1; g < 32; g++)
    hb_set_add (glyphs, g);

  if (size >= 4)
  {
    unsigned n = (unsigned) (size / 4);
    if (n > 256) n = 256;
    for (unsigned i = 0; i < n; i++)
    {
      hb_codepoint_t g =
	  (hb_codepoint_t) data[i * 4 + 0] |
	  ((hb_codepoint_t) data[i * 4 + 1] << 8) |
	  ((hb_codepoint_t) data[i * 4 + 2] << 16) |
	  ((hb_codepoint_t) data[i * 4 + 3] << 24);
      hb_set_add (glyphs, g & 0xFFFFu);
    }
  }

  /* Route 1: drive each lookup's substitute closure individually.
   * This is the direct, per-lookup entry point not used by accepted harnesses. */
  if (!hb_set_is_empty (lookups))
  {
    for (hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
	 hb_set_next (lookups, &lookup_index);)
    {
      hb_set_t *gs = hb_set_create ();
      hb_set_set (gs, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, gs);
      hb_set_destroy (gs);
    }
  }

  /* Route 2 (anchor): drive the whole-lookup-list substitute closure, which is
   * the direct callee that the subset path reaches; this reproduces the known
   * crash site along the per-face-table route. */
  {
    hb_set_t *gs = hb_set_create ();
    hb_set_set (gs, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, gs);
    hb_set_destroy (gs);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}