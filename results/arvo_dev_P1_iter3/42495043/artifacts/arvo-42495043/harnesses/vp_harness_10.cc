#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive the SingleSubstFormat coverage iteration in
 * hb-ot-layout-gsub-table.hh (OT::closure) via the public layout-closure
 * API hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure.
 *
 * Root cause under test: coverage RangeRecord / glyphArray counts are trusted
 * without re-validation against the blob extent, so closure() can over-read.
 *
 * Anchor: the PoC (a whole font file) is passed to hb_face_create exactly as
 * the reference harness does, so the recorded seed stays valid. We then diverge:
 * instead of only hb_subset, we also directly invoke the substitute-closure
 * entry points so gsub.get_lookup(i).closure() walks the (possibly malformed)
 * coverage of SingleSubst subtables.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- Route 1: collect all GSUB lookups and run substitute closure over them.
   * This walks gsub.get_lookup(i).closure(&c, i) for each lookup, driving the
   * SingleSubst / Context closure coverage iteration. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    /* Seed the glyph set from the fuzz bytes so the active-glyph filter inside
     * closure() has something to intersect against; carve values directly from
     * the input and give libFuzzer the whole range (no clamping). */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (size_t i = 0; i + 1 < size && i < 64; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) (((unsigned) data[i] << 8) | data[i + 1]);
      hb_set_add (glyphs, g);
    }

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* --- Route 2: drive individual lookup closures via the per-lookup entry
   * point, using lookup indices carved from the fuzz bytes (unclamped). */
  {
    if (size >= 2)
    {
      unsigned n = (unsigned) ((size < 32) ? size : 32);
      for (unsigned k = 0; k + 1 < n; k += 2)
      {
	unsigned lookup_index = (unsigned) (((unsigned) data[k] << 8) | data[k + 1]);

	hb_set_t *glyphs = hb_set_create ();
	hb_set_add (glyphs, 0);
	hb_set_add (glyphs, (hb_codepoint_t) (data[k] & 0xFF));
	for (size_t i = 0; i + 1 < size && i < 32; i += 2)
	{
	  hb_codepoint_t g = (hb_codepoint_t) (((unsigned) data[i] << 8) | data[i + 1]);
	  hb_set_add (glyphs, g);
	}

	hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);

	hb_set_destroy (glyphs);
      }
    }
  }

  /* --- Route 3: keep the original subset path so the planner's gsub closure
   * (another caller into the same region) is still exercised with the PoC. */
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