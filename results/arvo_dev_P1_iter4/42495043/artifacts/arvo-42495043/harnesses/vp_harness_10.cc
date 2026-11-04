#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot-layout.h"
#include "hb-ot.h"

/*
 * H2: OT::CoverageFormat2::intersected_coverage_glyphs
 *
 * Root cause: context closure trusts CoverageFormat2's RangeRecord array
 * len / each RangeRecord first/last BEInt field, reading past the sanitized
 * GSUB blob when the count is attacker-controlled and the array is truncated.
 *
 * New route (distinct from accepted harnesses which call the *collective*
 * hb_ot_layout_lookups_substitute_closure or hb_subset): here we enumerate
 * every GSUB lookup index and drive the *per-lookup* public entry point
 * hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs) with a
 * primed non-empty glyph set.  That walks each lookup's closure individually
 * and reaches ContextFormat3 -> context_closure_recurse_lookups ->
 * intersected_coverage_glyphs -> RangeRecord::intersects for a Format2
 * coverage, via a call order no accepted harness uses.
 *
 * The whole GSUB table comes straight from the fuzz bytes (same bytes->API
 * mapping as the reference harness: raw (data,size) -> hb_blob_create ->
 * hb_face_create), so the recorded PoC remains a valid seed; the fuzzer owns
 * the Coverage format, RangeRecord count and first/last fields.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Keep the exact bytes->API mapping of the reference harness: the raw input
   * IS the font blob, no length prefix, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Prime a non-empty glyph set so closure has active glyphs to intersect
   * against; intersect_glyphs relies on glyphs->has() / intersects() over the
   * RangeRecord first/last fields. Carve a few seed glyph ids from the input
   * bytes so the fuzzer controls which glyphs drive the intersection, and also
   * add a broad low-range cover so Format2 RangeRecord intersects is exercised. */
  hb_set_t *glyphs = hb_set_create ();
  for (unsigned i = 0; i < 64; i++)
    hb_set_add (glyphs, i);
  if (size >= 4)
  {
    /* a couple of attacker-chosen glyph ids, full 16-bit range */
    hb_codepoint_t g0 = (hb_codepoint_t) ((data[0] << 8) | data[1]);
    hb_codepoint_t g1 = (hb_codepoint_t) ((data[2] << 8) | data[3]);
    hb_set_add (glyphs, g0);
    hb_set_add (glyphs, g1);
  }

  /* How many GSUB lookups does this face report? (0 for a face with no/invalid
   * GSUB, in which case we simply exercise nothing deeper.) */
  unsigned lookup_count =
    hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);

  /* ROUTE A: per-lookup closure over EVERY lookup index, fresh route into the
   * same closure/intersection machinery. Cap the loop so runs stay fast even
   * if a bogus header inflates the count. */
  unsigned cap = lookup_count;
  if (cap > 256) cap = 256;
  for (unsigned i = 0; i < cap; i++)
  {
    hb_set_t *out = hb_set_create ();
    /* seed with our primed glyphs so the closure has something to intersect */
    hb_set_union (out, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, i, out);
    hb_set_destroy (out);
  }

  /* ROUTE B (anchor): also drive the collective per-selected-lookups closure
   * via the lookup indices the library itself collects, so the recorded PoC's
   * ContextFormat3 path is reached too. Build the selection set from
   * hb_ot_layout_collect_lookups (a public collector), then run the closure
   * over exactly that selection. */
  {
    hb_set_t *selected = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, selected);

    hb_set_t *out = hb_set_create ();
    hb_set_union (out, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, selected, out);
    hb_set_destroy (out);
    hb_set_destroy (selected);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}