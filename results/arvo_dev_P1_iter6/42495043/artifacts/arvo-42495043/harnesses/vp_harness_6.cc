#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* see src/failing-alloc.c */
extern "C" int alloc_state;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 8) return 0;

  alloc_state = size;

  /* Build the face from the raw bytes exactly as the reference harness does:
   * no length prefix, no re-encoding. The recorded PoC is a full sfnt with a
   * malformed GSUB CoverageFormat2, so it stays a valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: drive the GSUB lookup/feature collection machinery
   * directly before the anchored subset call. These public entry points
   * (hb_ot_layout_collect_features / hb_ot_layout_collect_lookups) are not
   * used by any accepted harness, and they walk the same GSUB
   * Script/Feature/Lookup/Context/Coverage structures that
   * _gsub_closure_glyphs_lookups_features later re-walks via closure_lookups.
   * This establishes a distinct crash stack entering the collection region
   * on the vulnerable build, and on the fixed build it is real preparatory
   * work before we take the closure_lookups route. */
  {
    hb_set_t *collected_lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
                                  HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr,
                                  collected_lookups);

    hb_set_t *collected_features = hb_set_create ();
    hb_ot_layout_collect_features (face,
                                   HB_OT_TAG_GSUB,
                                   nullptr, nullptr, nullptr,
                                   collected_features);

    /* Also exercise the GPOS twin of the same collection machinery — it
     * walks the identical Context/Coverage structures (H7 territory) so the
     * same trusted-length RangeRecord reads can fire here too. */
    hb_set_t *collected_lookups_gpos = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
                                  HB_OT_TAG_GPOS,
                                  nullptr, nullptr, nullptr,
                                  collected_lookups_gpos);

    /* Drive the substitute closure directly over each collected lookup — this
     * is the hb_ot_layout_lookup_substitute_closure per-index path feeding a
     * controlled glyph set, hitting OT::closure / context_closure_lookup and
     * the overflowing RangeRecord read along a route that does not go through
     * hb_subset's higher-level plan. */
    hb_set_t *glyphs = hb_set_create ();

    /* Carve seed glyph ids from the fuzz bytes so libFuzzer controls which
     * coverage entries the closure iterates — do not clamp. */
    unsigned n = size / 2;
    if (n > 64) n = 64;
    for (unsigned i = 0; i < n; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) (data[i * 2] | (data[i * 2 + 1] << 8));
      hb_set_add (glyphs, g);
    }
    hb_set_add (glyphs, 0);

    /* Per-lookup-index closure: exercises hb_ot_layout_lookup_substitute_closure
     * for each lookup index the fuzzer can reach. */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (collected_lookups, &li);)
    {
      hb_set_t *gl = hb_set_create ();
      hb_set_union (gl, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, li, gl);
      hb_set_destroy (gl);
    }

    /* Whole-GSUB substitute closure (lookups == collected set) — this is the
     * hb_ot_layout_lookups_substitute_closure driver that
     * _gsub_closure_glyphs_lookups_features calls first, driven here directly
     * over a fuzzer-controlled glyph set. */
    hb_ot_layout_lookups_substitute_closure (face, collected_lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (collected_lookups);
    hb_set_destroy (collected_features);
    hb_set_destroy (collected_lookups_gpos);
  }

  /* ---- ANCHOR: the subset path that reaches
   * _gsub_closure_glyphs_lookups_features and its closure_lookups pass.
   * Keep layout tables (GSUB/GPOS/GDEF) so close_over_gsub is true. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      /* Vary the option flags from the fuzz bytes so different subset modes
       * (retain_gids / drop_hints) drive the same closure path. */
      uint8_t flags = data[size - 1];
      hb_subset_input_set_drop_hints (input, flags & 0x1);
      hb_subset_input_set_retain_gids (input, (flags >> 1) & 0x1);

      /* Ensure the layout tables are kept so the GSUB closure runs. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      /* Populate the unicode set from fuzz bytes so cmap maps to gids that
       * seed the GSUB closure; these propagate into the Coverage walk. */
      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      unsigned m = size / 2;
      if (m > 32) m = 32;
      for (unsigned i = 0; i < m; i++)
      {
        hb_codepoint_t cp = (hb_codepoint_t) (data[i * 2] | (data[i * 2 + 1] << 8));
        hb_set_add (codepoints, cp);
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