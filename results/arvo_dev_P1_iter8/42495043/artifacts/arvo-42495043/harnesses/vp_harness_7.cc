#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

#include <cstdint>
#include <cstddef>

/* Declarations of the public layout-closure entry points we drive.
 * These are part of hb-ot-layout.h (pulled in via hb-ot.h), but declare
 * them defensively in case the include path differs. */
extern "C" {
hb_bool_t hb_ot_layout_has_substitution (hb_face_t *face);
void hb_ot_layout_collect_lookups (hb_face_t    *face,
                                   hb_tag_t      table_tag,
                                   const hb_tag_t *scripts,
                                   const hb_tag_t *languages,
                                   const hb_tag_t *features,
                                   hb_set_t     *lookup_indexes /* OUT */);
void hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
                                              const hb_set_t *lookups,
                                              hb_set_t       *glyphs /* OUT */);
void hb_ot_layout_lookup_substitute_closure (hb_face_t    *face,
                                             unsigned int  lookup_index,
                                             hb_set_t     *glyphs /* OUT */);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size == 0) return 0;

  /* Build a face from the whole input, same bytes-to-API mapping as the
   * reference harness: readonly in-memory blob, no re-encoding, no prefix. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: drive the GSUB substitution closure directly through the
   * public hb_ot_layout_lookups_substitute_closure / _lookup_ entry points,
   * which the subset harness never calls. These manage their own internal
   * bookkeeping sets (done_lookups_glyph_set, cur_intersected_glyphs) inside
   * the library; we only supply a valid `lookups` set and a valid `glyphs`
   * OUT set, both created via hb_set_create so nothing null is handed in.
   *
   * This reaches OT::intersected_coverage_glyphs via the context-closure
   * recursion over Coverage tables (both Format1 glyph-array and Format2
   * range-record variants) along a path distinct from hb_subset(). */

  /* Collect the real set of GSUB lookup indices present in the font. */
  hb_set_t *lookups = hb_set_create ();
  if (lookups)
  {
    hb_ot_layout_collect_lookups (face,
                                  HB_TAG ('G','S','U','B'),
                                  nullptr, nullptr, nullptr,
                                  lookups);

    /* Seed the glyph set that the closure will expand over.  Use a mix of
     * low glyph ids plus a few bytes carved from the fuzz input so that the
     * fuzzer can steer which glyphs intersect the Coverage glyph arrays. */
    hb_set_t *glyphs = hb_set_create ();
    if (glyphs)
    {
      hb_set_add (glyphs, 0); /* .notdef */
      for (hb_codepoint_t g = 1; g < 32; g++)
        hb_set_add (glyphs, g);

      /* Carve extra glyph ids from the input so mutation can drive which
       * glyphs are selected for closure (influences which Coverage ranges /
       * glyph-array entries get touched). */
      size_t take = size < 64 ? size : 64;
      for (size_t i = 0; i + 1 < take; i += 2)
      {
        hb_codepoint_t g = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
        hb_set_add (glyphs, g);
      }

      /* Primary new route: whole-set closure.  Library owns its bookkeeping. */
      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

      /* Secondary route: per-lookup closure, which enters the same dispatch
       * chain one lookup at a time (different call order into the region). */
      hb_codepoint_t li = HB_SET_VALUE_INVALID;
      unsigned iter = 0;
      while (hb_set_next (lookups, &li) && iter++ < 64)
      {
        hb_set_t *g2 = hb_set_create ();
        if (!g2) break;
        hb_set_add (g2, 0);
        for (hb_codepoint_t g = 1; g < 16; g++)
          hb_set_add (g2, g);
        hb_ot_layout_lookup_substitute_closure (face, li, g2);
        hb_set_destroy (g2);
      }

      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookups);
  }

  /* ---- ANCHOR: also drive the recorded-PoC route (hb_subset with layout
   * retained) so the seeded PoC still reaches the original crash site on the
   * vulnerable build, and on the fixed build the new route above has already
   * run. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);

      /* keep GSUB/GPOS/GDEF so the layout closure runs */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t c = 'A'; c <= 'Z'; c++)
        hb_set_add (codepoints, c);
      /* carve a few more codepoints from the input tail */
      if (size >= 4)
      {
        for (size_t i = 0; i + 1 < (size < 32 ? size : 32); i += 2)
          hb_set_add (codepoints,
                      (hb_codepoint_t) (data[size - 1 - i]));
      }

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}