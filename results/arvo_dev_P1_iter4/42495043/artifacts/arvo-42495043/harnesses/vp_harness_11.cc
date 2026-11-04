#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include <stddef.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: OT::CoverageFormat2::intersected_coverage_glyphs
 *
 * Route: hb_face_create(blob) then
 *        hb_ot_layout_lookups_substitute_closure(face, nullptr, glyphs)
 * which walks every GSUB lookup's closure and hits Format2 coverage
 * intersection -> RangeRecord::intersects -> BEInt read.
 *
 * The anchor keeps the reference harness's bytes-to-API mapping:
 * (data,size) are handed to hb_blob_create unchanged (READONLY, no
 * length prefix, no re-encoding), then wrapped into a face. We then
 * diverge: instead of driving hb_subset(), we drive
 * hb_ot_layout_lookups_substitute_closure directly on a primed,
 * non-empty glyph set, iterating ALL lookups (lookups == nullptr).
 *
 * The controlling fields (CoverageFormat2 RangeRecord count, each
 * RangeRecord first/last, Coverage offsets, lookupCount, etc.) all
 * live inside the GSUB table bytes which ARE (data,size) — the fuzzer
 * owns them directly; we do not clamp or re-shape them.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Prime a non-empty glyph set so the closure has active glyphs to
   * intersect against the (attacker-controlled) Coverage tables. Carve
   * a few seed glyph ids from the leading bytes, and also add a broad
   * spread so Format2 RangeRecord ranges are likely to intersect. */
  hb_set_t *glyphs = hb_set_create ();

  /* seed glyphs from the first bytes of the input */
  {
    hb_codepoint_t g0 = (hb_codepoint_t) ((data[0] << 8) | data[1]);
    hb_codepoint_t g1 = (hb_codepoint_t) ((data[2] << 8) | data[3]);
    hb_set_add (glyphs, g0);
    hb_set_add (glyphs, g1);
  }
  hb_set_add (glyphs, 0);
  for (hb_codepoint_t g = 0; g < 64; g++)
    hb_set_add (glyphs, g);

  /* Main route: iterate every GSUB lookup's closure (lookups == NULL),
   * driving the CoverageFormat2 intersection path. */
  hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

  /* Explore a sibling entry: collect lookups explicitly and re-run the
   * closure with an explicit lookup set, exercising the per-lookup
   * branch of hb_ot_layout_lookups_substitute_closure. */
  {
    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookup_indices);

    /* reset the glyph set to a fresh primed state */
    hb_set_t *glyphs2 = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 64; g++)
      hb_set_add (glyphs2, g);

    hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs2);

    /* Drive the single-lookup public entry for each collected lookup. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookup_indices, &li);)
    {
      hb_set_t *per = hb_set_create ();
      for (hb_codepoint_t g = 0; g < 64; g++)
	hb_set_add (per, g);
      hb_ot_layout_lookup_substitute_closure (face, li, per);
      hb_set_destroy (per);
    }

    hb_set_destroy (glyphs2);
    hb_set_destroy (lookup_indices);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}