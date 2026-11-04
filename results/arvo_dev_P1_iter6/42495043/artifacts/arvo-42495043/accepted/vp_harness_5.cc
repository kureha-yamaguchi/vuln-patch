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

/* Declared in hb-ot-layout.h but reach via the ot header above; this is the
 * plural closure entry point no accepted harness calls. */
extern "C" void
hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
                                         const hb_set_t *lookups,
                                         hb_set_t       *glyphs);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* see src/failing-alloc.c — keep the same allocation-pressure mapping as the
   * reference harness so the recorded PoC remains a valid seed. */
  alloc_state = size;

  /* Same bytes-to-API mapping as the reference harness: whole buffer is the
   * font blob, read-only, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE ----
   * Drive the GSUB substitute closure directly through the *plural* public
   * entry point (hb_ot_layout_lookups_substitute_closure), which no accepted
   * harness exercises. This walks every GSUB lookup's closure() — including
   * Context subtables whose inputCount/lookupCount headers (fuzzer-owned, in
   * the GSUB table bytes) can exceed the physical arrays — reaching
   * OT::context_closure_recurse_lookups and the RangeRecord/Coverage reads.
   *
   * We seed the closure glyph set from the fuzz input so the intersection
   * walk has live glyphs to chase through the recursion. */
  {
    /* Collect all GSUB lookup indices (route-in that no accepted harness uses
     * before the plural closure call). */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
                                  HB_TAG ('G','S','U','B'),
                                  nullptr, nullptr, nullptr,
                                  lookups);

    /* Seed glyph set: carve a handful of glyph ids straight from the fuzz
     * bytes so mutation controls which glyphs enter the closure walk. Give
     * the fuzzer the whole 16-bit range; do not clamp to "safe" gids. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0); /* notdef, mirrors _populate_gids_to_retain */
    for (size_t i = 0; i + 1 < size && i < 64; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add (glyphs, g);
    }

    /* First drive with the collected lookup subset (the branch that iterates
     * `lookups` explicitly in hb_ot_layout_lookups_substitute_closure). */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    /* Then drive the all-lookups branch (lookups == nullptr) over the same
     * parsed state: a second, distinct code path into the same closure walk,
     * re-entrant over the now-grown glyph set. */
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ---- ANCHOR ----
   * Keep the recorded-PoC route alive so the seed still reproduces on the
   * vulnerable build: run the full subset path with layout retained, exactly
   * as the reference harness does (same flags mapping). */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      uint8_t flags = size ? data[0] : 0;
      hb_subset_input_set_drop_hints (input, flags & (1 << 0));
      hb_subset_input_set_retain_gids (input, flags & (1 << 2));

      /* Retain layout tables so the GSUB closure runs during planning. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      /* Seed unicodes from fuzz bytes so cmap maps to real gids feeding the
       * closure. */
      for (size_t i = 0; i + 1 < size && i < 128; i += 2)
        hb_set_add (codepoints, (hb_codepoint_t) ((data[i] << 8) | data[i + 1]));
      /* ASCII cover like the reference harness, to keep the PoC viable. */
      static const hb_codepoint_t text[] =
        { 'A','B','C','D','E','X','Y','Z','1','2','3','@','_','%','&',')','*','$','!' };
      for (size_t i = 0; i < sizeof (text) / sizeof (text[0]); i++)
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