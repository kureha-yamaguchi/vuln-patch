#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive the SingleSubstFormat coverage-iteration closure path.
 *
 * The recorded PoC reaches BEInt<unsigned short>::operator unsigned short()
 * through the coverage closure walk in OT::...::closure() during GSUB
 * substitution closure. The reference subset fuzzer reaches that region via
 * hb_subset -> _gsub_closure_glyphs_lookups_features ->
 * hb_ot_layout_lookups_substitute_closure -> gsub.get_lookup(i).closure().
 *
 * This harness keeps the PoC's bytes-to-API mapping (the whole buffer becomes
 * a face) but diverges by calling the public closure entry points directly:
 *   - hb_ot_layout_lookups_substitute_closure (all lookups)
 *   - hb_ot_layout_lookup_substitute_closure (per-lookup, carved index)
 * both of which walk the (this+coverage) iteration in OT::closure without
 * re-validating the RangeRecord/glyphArray extent against the blob.
 *
 * It also still exercises hb_subset so the original planner path is retained.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Seed set of glyphs to close over; carve some glyph ids from the input
   * so libFuzzer can steer which glyphs become active in the coverage walk. */
  hb_set_t *seed = hb_set_create ();
  hb_set_add (seed, 0);
  for (unsigned i = 0; i + 1 < size && i < 64; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
    hb_set_add (seed, g);
  }

  /* Route 1: close over ALL GSUB lookups (lookups == nullptr path). */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route 2: collect the real GSUB lookup indices and close over that set. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Route 3: per-lookup closure, driving a file-controlled lookup index so
   * individual SingleSubst subtables get their coverage walked directly. */
  {
    unsigned lookup_index = 0;
    if (size >= 2)
      lookup_index = (unsigned) ((data[0] << 8) | data[1]);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
    hb_set_destroy (glyphs);

    /* A couple of low indices too, in case the carved one is out of range. */
    for (unsigned li = 0; li < 4; li++)
    {
      hb_set_t *g2 = hb_set_create ();
      hb_set_union (g2, seed);
      hb_ot_layout_lookup_substitute_closure (face, li, g2);
      hb_set_destroy (g2);
    }
  }

  hb_set_destroy (seed);

  /* Retain the original planner route as an anchor so the recorded PoC
   * still drives the subset code path as well. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      const hb_codepoint_t text[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	  '3', '@', '_', '%', '&', ')', '*', '$', '!' };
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