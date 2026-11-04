#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive OT::closure (SingleSubstFormat coverage iteration) via the public
 * closure entry points:
 *   - hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs)
 *   - hb_ot_layout_lookup_substitute_closure  (face, lookup_index, glyphs)
 *
 * These walk gsub.get_lookup(i).closure(), which for a SingleSubst subtable
 * iterates (this+coverage) and reads the coverage RangeRecord / glyphArray
 * via BEInt<unsigned short> without re-validating the table-declared counts
 * against the blob extent. A truncated / lie-counted coverage therefore runs
 * the 2-byte big-endian read past the end of the heap buffer.
 *
 * The main input (data, size) is passed to hb_blob_create / hb_face_create
 * exactly as the reference harness does, so the recorded PoC remains a valid
 * seed. We then diverge: instead of going through hb_subset only, we also hit
 * the closure APIs directly, carving the seed glyph(s) and the lookup index
 * from the fuzz bytes so libFuzzer controls the recursion target.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve control fields from the tail of the input so mutation reaches them
   * without disturbing the GSUB table bytes at the front. */
  uint32_t ctrl_lookup = 0;
  uint32_t seed_glyph0  = 1;
  uint32_t seed_glyph1  = 0;
  uint8_t  mode_flags   = 0;

  if (size >= 13)
  {
    const uint8_t *p = data + size - 13;
    mode_flags  =  p[0];
    ctrl_lookup = ((uint32_t) p[1] <<  8) | (uint32_t) p[2];
    seed_glyph0 = ((uint32_t) p[3] << 24) | ((uint32_t) p[4] << 16) |
		  ((uint32_t) p[5] <<  8) |  (uint32_t) p[6];
    seed_glyph1 = ((uint32_t) p[7] << 24) | ((uint32_t) p[8] << 16) |
		  ((uint32_t) p[9] <<  8) |  (uint32_t) p[10];
  }

  /* ---- Route A: substitute-closure over ALL lookups (no filter) ----
   * Mirrors _gsub_closure_glyphs_lookups_features -> the crash path, but
   * driven directly with a fuzz-seeded glyph set. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, seed_glyph0 & 0xFFFFu);
    hb_set_add (glyphs, seed_glyph1 & 0xFFFFu);
    if (mode_flags & 0x01)
    {
      /* widen the active set to exercise more coverage filtering */
      for (hb_codepoint_t g = 1; g < 64; g++)
	hb_set_add (glyphs, g);
    }
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* ---- Route B: substitute-closure over a single fuzz-chosen lookup ----
   * Uses the lookups-filter variant so the recursion target index is
   * controlled by the input. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_set_add (lookups, ctrl_lookup);
    /* add a couple more to broaden the walk */
    hb_set_add (lookups, (ctrl_lookup + 1) & 0xFFFFu);
    hb_set_add (lookups, ctrl_lookup & 0x7Fu);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, seed_glyph0 & 0xFFFFu);
    hb_set_add (glyphs, seed_glyph1 & 0xFFFFu);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ---- Route C: single-lookup closure entry point ----
   * hb_ot_layout_lookup_substitute_closure reaches the same
   * gsub.get_lookup(i).closure() -> SingleSubst coverage read. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, seed_glyph0 & 0xFFFFu);
    hb_set_add (glyphs, seed_glyph1 & 0xFFFFu);

    hb_ot_layout_lookup_substitute_closure (face, ctrl_lookup, glyphs);

    hb_set_destroy (glyphs);
  }

  /* ---- Route D: keep the original subset anchor so the PoC still reaches
   * its own site through the subset planner. ---- */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, mode_flags & 0x02);
      hb_subset_input_set_retain_gids (input, mode_flags & 0x04);

      /* make sure GSUB/GPOS/GDEF are kept so closure runs */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      const hb_codepoint_t text[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	  '3', '@', '_', '%', '&', ')', '*', '$', '!' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_set_add (codepoints, text[i]);
      hb_set_add (codepoints, seed_glyph0 & 0xFFFFu);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}