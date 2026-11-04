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

// Public layout API declarations reached through hb.h via hb-subset.h chain.
// We call hb_ot_layout_collect_lookups + hb_ot_layout_lookups_substitute_closure
// (the shaping/closure entry point) to open a route into
// CoverageFormat2::intersected_coverage_glyphs distinct from the subset-plan path.
#include "hb-ot.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create((const char *) data, size,
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create(blob, 0);

  // ---- NEW ROUTE ----
  // Drive GSUB substitution closure directly over the whole set of GSUB
  // lookups collected from the font. This reaches
  // hb_ot_layout_lookups_substitute_closure -> SubstLookup::closure ->
  // ContextFormat*::closure -> context_closure_recurse_lookups ->
  // intersected_coverage_glyphs -> CoverageFormat2::intersected_coverage_glyphs
  // without going through the subset plan, and without supplying any
  // unvalidated lookup index ourselves (we pass the library-collected set).
  {
    hb_set_t *lookup_indices = hb_set_create();
    hb_ot_layout_collect_lookups(face,
                                 HB_OT_TAG_GSUB,
                                 nullptr,
                                 nullptr,
                                 nullptr,
                                 lookup_indices);

    hb_set_t *glyphs = hb_set_create();
    // Seed the closure glyph set with some glyph ids derived from the fuzz
    // bytes so the Coverage/RangeRecord intersection actually has candidates.
    hb_set_add(glyphs, 0); // notdef, always valid
    for (size_t i = 0; i + 1 < size && i < 64; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add(glyphs, g);
    }

    // Closure over exactly the collected (valid) lookup indices. The library
    // owns which indices are visited; we only feed it a legitimate set.
    hb_ot_layout_lookups_substitute_closure(face, lookup_indices, glyphs);

    hb_set_destroy(glyphs);
    hb_set_destroy(lookup_indices);
  }

  // ---- ANCHOR ----
  // Keep the reference harness's bytes-to-API mapping for the main input so the
  // recorded PoC remains a valid seed: subset the same GSUB container, letting
  // the fuzzer mutate Coverage offset/count/RangeRecord fields.
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail();
    if (input)
    {
      // Carve flags directly from the input so the fuzzer owns the modes.
      bool drop_hints  = size > 0 && (data[0] & (1 << 0));
      bool retain_gids = size > 0 && (data[0] & (1 << 2));
      hb_subset_input_set_drop_hints(input, drop_hints);
      hb_subset_input_set_retain_gids(input, retain_gids);

      // Ensure layout tables are retained so GSUB closure runs during subset.
      hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G', 'S', 'U', 'B'));
      hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G', 'P', 'O', 'S'));
      hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set(input);
      const hb_codepoint_t text[] =
        {
          'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
          '3', '@', '_', '%', '&', ')', '*', '$', '!'
        };
      for (unsigned i = 0; i < sizeof(text) / sizeof(text[0]); i++)
        hb_set_add(codepoints, text[i]);

      // Also seed codepoints from the fuzz bytes to widen the closure set.
      for (size_t i = 0; i + 1 < size && i < 32; i += 2)
        hb_set_add(codepoints, (hb_codepoint_t) ((data[i] << 8) | data[i + 1]));

      hb_face_t *result = hb_subset(face, input);
      if (result)
      {
        hb_blob_t *rblob = hb_face_reference_blob(result);
        unsigned int length = 0;
        const char *rdata = hb_blob_get_data(rblob, &length);
        unsigned int bytes_count = 0;
        for (unsigned int i = 0; i < length; ++i)
          if (rdata[i]) ++bytes_count;
        (void) bytes_count;
        hb_blob_destroy(rblob);
        hb_face_destroy(result);
      }

      hb_subset_input_destroy(input);
    }
  }

  hb_face_destroy(face);
  hb_blob_destroy(blob);

  return 0;
}