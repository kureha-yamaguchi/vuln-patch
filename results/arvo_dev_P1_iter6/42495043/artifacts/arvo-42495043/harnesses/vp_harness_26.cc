#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* H4: OT::closure via GSUB SingleSubst lookup with a malformed Coverage.
 *
 * Route: build an sfnt wrapper around the fuzz bytes (same bytes-to-API
 * mapping as the reference harness: (data,size) -> hb_blob_create ->
 * hb_face_create), then drive the GSUB substitute-closure one lookup at a
 * time through hb_ot_layout_lookup_substitute_closure(). That public entry
 * calls OT::SubstLookup::closure which, for a SingleSubst subtable, reaches
 * OT::closure() iterating (this+coverage) -- the same unsanitized
 * CoverageFormat2 RangeRecord / glyphArray read as the PoC, but reached via a
 * per-lookup path and seeded with attacker-chosen active glyphs instead of
 * the subset driver.
 *
 * New routes vs the accepted set:
 *   - hb_ot_layout_table_get_lookup_count (public, not in covered list)
 *   - hb_ot_layout_lookup_collect_glyphs  (public, not in covered list)
 * both walk the same Coverage structures, and we drive them before the
 * anchored substitute-closure so that on a fixed build the harness keeps
 * exploring.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8) return 0;

  /* Carve a few controlling bytes from the head without disturbing the
   * bytes-to-face mapping (the whole buffer is still handed to hb_face). */
  uint32_t seed_glyph = ((uint32_t) data[0] << 8) | data[1];
  uint32_t face_index = data[2] & 0x0f;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, face_index);

  /* ---- New route 1: enumerate GSUB lookups via a public counter. ---- */
  unsigned int lookup_count =
      hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);

  /* Clamp iteration so we stay fast, but let the fuzzer reach any lookup. */
  unsigned int max_iter = lookup_count;
  if (max_iter > 64) max_iter = 64;

  /* ---- New route 2: collect coverage glyphs per lookup. This walks the
   * same Coverage tables (incl. CoverageFormat2 RangeRecord arrays) through
   * a distinct public entry point before we hit the anchored closure. ---- */
  for (unsigned int i = 0; i < max_iter; i++)
  {
    hb_set_t *before = hb_set_create ();
    hb_set_t *input  = hb_set_create ();
    hb_set_t *after  = hb_set_create ();
    hb_set_t *output = hb_set_create ();

    hb_ot_layout_lookup_collect_glyphs (face, HB_OT_TAG_GSUB, i,
					before, input, after, output);

    hb_set_destroy (before);
    hb_set_destroy (input);
    hb_set_destroy (after);
    hb_set_destroy (output);
  }

  /* ---- Anchor: drive the substitute closure per-lookup with an
   * attacker-controlled active glyph set. This routes directly into
   * OT::SubstLookup::closure -> SingleSubst OT::closure -> hb_iter(coverage),
   * the overflowing Coverage read. ---- */
  for (unsigned int i = 0; i < max_iter; i++)
  {
    hb_set_t *glyphs = hb_set_create ();

    /* Seed the active glyph set with fuzz-controlled codepoints so that
     * parent_active_glyphs()/the coverage filter actually iterate. */
    hb_set_add (glyphs, seed_glyph & 0xFFFFu);
    hb_set_add (glyphs, (seed_glyph + 1) & 0xFFFFu);
    for (unsigned int k = 0; k + 1 < size && k < 32; k += 2)
    {
      uint32_t g = ((uint32_t) data[k] << 8) | data[k + 1];
      hb_set_add (glyphs, g & 0xFFFFu);
    }

    hb_ot_layout_lookup_substitute_closure (face, i, glyphs);

    hb_set_destroy (glyphs);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}