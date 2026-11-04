#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive OT::closure (SingleSubstFormat coverage iteration) via the
 * public API hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure.
 *
 * The PoC bytes are passed to hb_face_create exactly as the reference subset
 * fuzzer does (blob over (data,size), no re-encoding), so the recorded PoC
 * remains a valid seed. Then we diverge: instead of (only) hb_subset we invoke
 * the GSUB substitute-closure entry points directly, which walk
 * gsub.get_lookup(i).closure() over the (possibly malformed) coverage tables,
 * reaching the same RangeRecord/glyphArray BEInt reads along a different route.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a seed glyph set from the fuzz bytes so the closure has active
   * glyphs to filter/intersect against. Give libFuzzer the whole range of
   * glyph ids; do not clamp. */
  hb_set_t *seed = hb_set_create ();
  {
    /* Always seed notdef so closure has something to chew on. */
    hb_set_add (seed, 0);

    size_t n = size < 64 ? size : 64;
    for (size_t i = 0; i + 1 < n; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add (seed, g);
    }
  }

  /* Route A: close over ALL GSUB lookups (lookups == nullptr path).
   * This iterates every lookup and calls .closure(), walking each subtable's
   * coverage via BEInt reads. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route B: collect the real GSUB lookup indices and close over that set.
   * Exercises the lookups != nullptr branch. */
  {
    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookup_indices);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs);
    hb_set_destroy (glyphs);

    /* Route C: per-lookup closure via the single-lookup entry point.
     * Drives OT::closure for each individual lookup index, including ones a
     * crafted file may claim exist. Also drive a few file-controlled indices
     * directly (not clamped) to reach lookups the collection path skipped. */
    hb_codepoint_t idx = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookup_indices, &idx))
    {
      hb_set_t *glyphs = hb_set_create ();
      hb_set_union (glyphs, seed);
      hb_ot_layout_lookup_substitute_closure (face, idx, glyphs);
      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookup_indices);
  }

  /* Route D: raw file-controlled lookup indices, so the index driving
   * gsub.get_lookup(i).closure() comes straight from the fuzz bytes. */
  if (size >= 2)
  {
    unsigned int li = (unsigned int) ((data[0] << 8) | data[1]);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (seed);

  /* Keep the anchor: also run the subset path like the reference harness so
   * the recorded PoC remains meaningful for the planner route too. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      const hb_codepoint_t text[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_set_add (codepoints, text[i]);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}