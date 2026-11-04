#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot-layout.h"

/*
 * H2: OT::CoverageFormat2::intersected_coverage_glyphs
 *
 * Root cause: context/lookup closure trusts attacker-controlled RangeRecord
 * counts (CoverageFormat2 rangeRecord.len) and reads first/last BEInt fields
 * past the sanitized GSUB blob.
 *
 * Direct route: hb_face_create(blob) then
 *   hb_ot_layout_lookups_substitute_closure(face, NULL, glyphs)
 * which iterates EVERY GSUB lookup's closure() and reaches
 * intersected_coverage_glyphs on any Format2 coverage, independent of the
 * ContextFormat3 subtable used by the recorded PoC.  Passing a non-empty
 * glyph set makes the intersection path actually touch the RangeRecord
 * first/last fields.
 *
 * We keep the reference harness's bytes->API mapping (the whole (data,size)
 * blob is handed to hb_face_create unmodified) so the recorded PoC remains a
 * valid seed, then diverge by driving the parsed face through the substitute
 * closure API directly rather than through hb_subset.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes->blob mapping as the reference harness: no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Prime a non-empty glyph set so intersects() actually tests RangeRecords.
   * Carve a few seed glyph ids from the tail of the fuzz input so the fuzzer
   * controls which glyphs participate; always include a handful of low gids
   * (which are what the PoC's coverage ranges tend to reference). */
  hb_set_t *glyphs = hb_set_create ();
  for (hb_codepoint_t g = 0; g < 32; g++)
    hb_set_add (glyphs, g);

  if (size >= 8)
  {
    /* Extra attacker-chosen glyph ids carved from the input bytes. */
    unsigned n = (data[0] & 0x1f) + 1;
    for (unsigned i = 0; i < n && (i * 2 + 2) <= size; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[i * 2] |
			 ((hb_codepoint_t) data[i * 2 + 1] << 8);
      hb_set_add (glyphs, g);
    }
  }

  /* Route 1: iterate ALL GSUB lookups (lookups == nullptr). This is the most
   * direct public entry into the closure/intersection machinery and does not
   * depend on the subset plan path. */
  hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

  hb_set_destroy (glyphs);

  /* Route 2: drive individual lookups via the single-lookup closure entry
   * point so we exercise the per-lookup dispatch directly as well. Bound the
   * number of lookups we poke so per-input work stays small. */
  {
    unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
    if (lookup_count > 64) lookup_count = 64;

    hb_set_t *g2 = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 32; g++)
      hb_set_add (g2, g);

    for (unsigned i = 0; i < lookup_count; i++)
      hb_ot_layout_lookup_substitute_closure (face, i, g2);

    hb_set_destroy (g2);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}