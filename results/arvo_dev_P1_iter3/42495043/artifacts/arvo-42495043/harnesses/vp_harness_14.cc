#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive the SingleSubstFormat coverage iteration in
 * hb-ot-layout-gsub-table.hh via hb_ot_layout_lookup_substitute_closure /
 * hb_ot_layout_lookups_substitute_closure. These public entry points walk
 * gsub.get_lookup(i).closure() over a (possibly malformed) coverage table,
 * reading RangeRecord/glyphArray BEInt<unsigned short> fields without
 * re-validating them against the blob extent — the same root cause as the
 * recorded CoverageFormat2 crash, reached through a different public route
 * than the subset planner.
 *
 * Anchor: pass (data, size) to hb_face_create exactly as the reference
 * harness does (HB_MEMORY_MODE_READONLY blob, face index 0), so the recorded
 * PoC remains a valid seed. Then diverge: instead of only calling hb_subset,
 * drive the closure directly over fuzz-controlled lookup indices and seed
 * glyphs so the coverage walk sees attacker-controlled counts/offsets.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a few control bytes from the tail so they do not disturb the
   * head (GSUB table structure) that the PoC shaped. */
  uint32_t ctrl_a = 0, ctrl_b = 0, seed_glyph = 0;
  if (size >= 12)
  {
    const uint8_t *p = data + size - 12;
    ctrl_a     = (uint32_t) p[0] | ((uint32_t) p[1] << 8)
	       | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
    ctrl_b     = (uint32_t) p[4] | ((uint32_t) p[5] << 8)
	       | ((uint32_t) p[6] << 16) | ((uint32_t) p[7] << 24);
    seed_glyph = (uint32_t) p[8] | ((uint32_t) p[9] << 8)
	       | ((uint32_t) p[10] << 16) | ((uint32_t) p[11] << 24);
  }

  /* ---- Route 1: collect GSUB lookups, close over all of them. ---- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    /* Seed the glyph set with a handful of glyphs including a
     * fuzz-controlled one; the closure walks each lookup's coverage over
     * these active glyphs. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, (hb_codepoint_t) (seed_glyph & 0xFFFFu));
    hb_set_add (glyphs, (hb_codepoint_t) (ctrl_a & 0xFFFFu));
    hb_set_add (glyphs, (hb_codepoint_t) ((ctrl_a >> 16) & 0xFFFFu));
    hb_set_add (glyphs, (hb_codepoint_t) (ctrl_b & 0xFFFFu));

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ---- Route 2: close over a single fuzz-chosen lookup index. ---- */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, (hb_codepoint_t) (seed_glyph & 0xFFFFu));
    hb_set_add (glyphs, (hb_codepoint_t) ((ctrl_b >> 16) & 0xFFFFu));

    unsigned int lookup_index = ctrl_a; /* unclamped: let libFuzzer explore */
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);

    hb_set_destroy (glyphs);
  }

  /* ---- Route 3: close over all lookups (lookups == nullptr path). ---- */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, (hb_codepoint_t) (ctrl_a & 0xFFFFu));
    hb_set_add (glyphs, (hb_codepoint_t) (ctrl_b & 0xFFFFu));
    hb_set_add (glyphs, (hb_codepoint_t) (seed_glyph & 0xFFFFu));

    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (glyphs);
  }

  /* ---- Route 4: also exercise the subset planner path (anchor). ---- */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, (ctrl_b & 1) != 0);

      /* Keep layout tables so GSUB closure runs during planning. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      hb_set_add (codepoints, 'A');
      hb_set_add (codepoints, 'B');
      hb_set_add (codepoints, (hb_codepoint_t) (seed_glyph & 0x10FFFFu));

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}