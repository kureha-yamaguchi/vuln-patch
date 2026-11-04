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

extern "C" {
/* Public layout-closure entry points (declared in hb-ot-layout.h). */
void hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
                                              const hb_set_t *lookups,
                                              hb_set_t       *glyphs);
void hb_ot_layout_lookup_substitute_closure (hb_face_t *face,
                                             unsigned int lookup_index,
                                             hb_set_t *glyphs);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8) return 0;

  /* Keep the reference harness's bytes->API mapping: the whole (data,size)
   * buffer is the font blob, no re-encoding, no length prefix. This keeps the
   * recorded GSUB PoC a valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a seed glyph set from the fuzz bytes so the closure walk starts with
   * a non-trivial active-glyph set. These glyph ids are fed straight into the
   * closure; do NOT clamp them — the intersects()/intersected_coverage_glyphs
   * walk iterates the on-disk RangeRecord/glyphArray against this set. */
  hb_set_t *glyphs = hb_set_create ();

  /* Add a spread of glyph ids derived from the input so that the
   * hb_set_t::intersects(first,last) test inside RangeRecord::intersects fires
   * for many ranges, driving execution into the per-record BEInt reads. */
  for (size_t i = 0; i + 1 < size && i < 64; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
    hb_set_add (glyphs, g);
  }
  /* Ensure notdef + a couple of low ids are present (typical closure seed). */
  hb_set_add (glyphs, 0);
  hb_set_add (glyphs, 1);
  hb_set_add (glyphs, 2);

  /* ROUTE 1 (new): collect GSUB lookups and run the substitute closure over
   * ALL of them explicitly. This reaches every GSUB subtable's closure()
   * dispatch — including Context/ChainContext formats whose recursed sublookups
   * use CoverageFormat2 — independent of script/feature reachability, which the
   * subset path would otherwise prune. This is H2's intended site:
   * CoverageFormat2::intersected_coverage_glyphs reached via a context branch. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
                                  HB_OT_TAG_GSUB,
                                  nullptr,
                                  nullptr,
                                  nullptr,
                                  lookups);

    /* Drive the full-set closure (lookups != nullptr branch). */
    hb_set_t *glyphs_copy = hb_set_create ();
    hb_set_union (glyphs_copy, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs_copy);
    hb_set_destroy (glyphs_copy);

    /* ROUTE 2 (new): the nullptr-lookups branch iterates get_lookup_count()
     * directly and closes over every lookup index regardless of what
     * collect_lookups returned. This hits lookups unreachable from any script,
     * a path neither the subset closure nor a collected-set closure exercises. */
    hb_set_t *glyphs_all = hb_set_create ();
    hb_set_union (glyphs_all, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs_all);
    hb_set_destroy (glyphs_all);

    /* ROUTE 3 (new): per-lookup single-index closure. The lookup index is
     * carved directly from the fuzz bytes and NOT bounds-checked here, so the
     * fuzzer can steer which lookup's Context/Coverage gets walked. */
    uint32_t idx = (uint32_t) ((data[0] << 8) | data[1]);
    hb_set_t *glyphs_one = hb_set_create ();
    hb_set_union (glyphs_one, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, idx, glyphs_one);
    hb_set_destroy (glyphs_one);

    /* Also drive each collected lookup index individually, so a single
     * malformed CoverageFormat2 subtable is isolated per call. */
    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &li) && guard++ < 256)
    {
      hb_set_t *gs = hb_set_create ();
      hb_set_union (gs, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, li, gs);
      hb_set_destroy (gs);
    }

    hb_set_destroy (lookups);
  }

  /* ANCHOR: also drive the recorded-PoC route (subset) so the seed still
   * reproduces its original site, but after the new routes above have run. On
   * the fixed build, where the overflow is gone, control reaches here and the
   * fuzzer explores both the closure routes and the subset path. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);

      /* Keep GSUB/GPOS/GDEF so the subset closure walks layout. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
        hb_set_add (codepoints, cp);
      /* Add fuzz-driven unicodes too. */
      for (size_t i = 0; i + 1 < size && i < 32; i += 2)
        hb_set_add (codepoints, (hb_codepoint_t) ((data[i] << 8) | data[i + 1]));

      hb_face_t *result = hb_subset (face, input);
      hb_blob_t *rb = hb_face_reference_blob (result);
      unsigned int length = 0;
      const char *rd = hb_blob_get_data (rb, &length);
      unsigned int sum = 0;
      for (unsigned int i = 0; i < length; ++i)
        if (rd[i]) ++sum;
      (void) sum;
      hb_blob_destroy (rb);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}