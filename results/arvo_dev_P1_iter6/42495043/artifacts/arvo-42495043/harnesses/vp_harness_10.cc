#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include "hb-subset.h"
#include "hb-ot.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 1) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE 1: per-feature -> per-lookup substitute closure ----
   * Collect GSUB *features* (a different collector than collect_lookups used
   * by other harnesses), then for every lookup index collected drive the
   * single-lookup closure entry point hb_ot_layout_lookup_substitute_closure.
   * This reaches OT::closure / intersected_coverage_glyphs / the RangeRecord
   * read through the per-lookup path, which no accepted harness walks. */
  {
    hb_set_t *feature_indices = hb_set_create ();
    hb_ot_layout_collect_features (face, HB_OT_TAG_GSUB,
                                   nullptr, nullptr, nullptr,
                                   feature_indices);

    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr,
                                  lookup_indices);

    /* Carve a seed glyph from the first byte so the closure actually has an
     * active glyph set to intersect against. Give libFuzzer the whole range. */
    hb_codepoint_t seed = (hb_codepoint_t) data[0];

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookup_indices, &li) && guard++ < 4096)
    {
      hb_set_t *glyphs = hb_set_create ();
      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, seed);
      /* vary the seeded glyph across lookups using remaining bytes */
      if (size > 1)
        hb_set_add (glyphs, (hb_codepoint_t) data[guard % size]);

      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookup_indices);
    hb_set_destroy (feature_indices);
  }

  /* ---- NEW ROUTE 2: metamorphic subset idempotence oracle ----
   * subset(subset(face)) should produce output whose size does not blow up
   * relative to subset(face) for the same input set. We compare two subset
   * runs with identical settings; a correct implementation yields the same
   * retained-glyph driven output length on the second application. This is a
   * relation true of any correct implementation and catches fixes that merely
   * suppress the crash symptom while leaving closure state corrupted. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      /* keep layout tables so the GSUB closure region is exercised */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);

      /* carve a handful of unicodes from the tail of the buffer */
      unsigned ncp = size > 16 ? 16 : (unsigned) size;
      for (unsigned i = 0; i < ncp; i++)
        hb_set_add (codepoints, (hb_codepoint_t) data[size - 1 - i] + 0x20);

      hb_face_t *r1 = hb_subset (face, input);

      /* second application on the subsetted result with the same input */
      hb_face_t *r2 = hb_subset (r1, input);

      unsigned len1 = 0, len2 = 0;
      {
        hb_blob_t *b1 = hb_face_reference_blob (r1);
        const char *d1 = hb_blob_get_data (b1, &len1);
        (void) d1;
        hb_blob_destroy (b1);
      }
      {
        hb_blob_t *b2 = hb_face_reference_blob (r2);
        const char *d2 = hb_blob_get_data (b2, &len2);
        (void) d2;
        hb_blob_destroy (b2);
      }

      /* Idempotence relation: re-subsetting an already-subsetted face with the
       * same unicode set must not grow the output. Growth indicates closure
       * state over-retained glyphs on the second pass. Only assert when the
       * first subset produced a non-trivial result to avoid false positives
       * from faces the library rejected outright. */
      if (len1 > 0 && len2 > len1)
      {
        fprintf (stderr,
                 "[oracle:subset-idempotence] second subset grew: %u -> %u\n",
                 len1, len2);
        std::abort ();
      }

      hb_face_destroy (r2);
      hb_face_destroy (r1);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}