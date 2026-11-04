#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive the SingleSubstFormat coverage iteration in
 * hb-ot-layout-gsub-table.hh via the public substitute-closure API.
 *
 * Route:
 *   hb_blob_create -> hb_face_create (PoC bytes, same mapping as the
 *   reference harness) -> hb_ot_layout_collect_lookups (GSUB) ->
 *   hb_ot_layout_lookups_substitute_closure / per-lookup
 *   hb_ot_layout_lookup_substitute_closure, which walk
 *   gsub.get_lookup(i).closure(), reaching OT::closure's
 *   '(this+coverage)' iteration and RangeRecord/glyphArray BEInt reads.
 *
 * The malformed coverage count / RangeRecord fields come straight from the
 * fuzzed GSUB table in (data, size); we also seed the glyph set with
 * file-controlled codepoints so the closure actually walks coverage.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Collect all GSUB lookups declared by the (possibly malformed) font. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				nullptr, nullptr, nullptr, lookups);

  /* Build a seed glyph set, partly file-controlled so the closure has
   * active glyphs to filter against the coverage table. */
  hb_set_t *seed = hb_set_create ();
  hb_set_add (seed, 0);
  for (hb_codepoint_t g = 0; g < 32; g++)
    hb_set_add (seed, g);

  /* Carve some extra seed glyphs from the fuzz bytes (big-endian u16). */
  for (size_t i = 0; i + 1 < size && i < 64; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
    hb_set_add (seed, g & 0xFFFFu);
  }

  /* Route A: close over ALL GSUB lookups at once. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route B: close over all lookups (nullptr selector -> every lookup). */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route C: drive each lookup individually through the per-lookup entry
   * point, which reaches the same get_lookup(i).closure() -> OT::closure
   * coverage walk one subtable at a time. */
  for (hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
       hb_set_next (lookups, &lookup_index);)
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookup_substitute_closure (face,
					    (unsigned) lookup_index,
					    glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route D: also exercise a few out-of-range lookup indices directly. */
  for (unsigned i = 0; i < 4; i++)
  {
    unsigned li = 0;
    if (size >= (i + 1))
      li = data[size - 1 - i];
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (seed);
  hb_set_destroy (lookups);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}