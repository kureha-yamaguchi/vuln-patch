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

/*
 * H3 harness: drive the context-closure machinery through the SUBSET plan
 * path (hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain ->
 * _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure
 * -> SubstLookup::closure -> ContextFormat1/2 closure ->
 * context_closure_recurse_lookups -> intersected_glyphs_func on a
 * CoverageFormat2 RangeRecord array).
 *
 * The accepted harnesses already reach hb_ot_layout_lookups_substitute_closure
 * directly and hb_ot_layout_lookup_substitute_closure.  This harness opens the
 * SUBSET route (hb_subset / hb_subset_plan_create path) which exercises the
 * SAME trusted-count assumption in context_closure_recurse_lookups but via a
 * different public entry point, and additionally steers input unicodes so that
 * the class-based / coverage-based branches (ContextFormat1 SimpleContext and
 * ContextFormat2 ClassBasedContext) are driven with attacker-controlled
 * seqIndex/value fields.
 *
 * The (data,size) blob is passed to hb_face_create exactly as the reference
 * harness does (HB_MEMORY_MODE_READONLY, no re-encoding), so the recorded PoC
 * remains a valid seed.  We then carve a handful of bytes to choose the subset
 * flags and the unicode/glyph seeds that steer which lookup branch is taken.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ANCHOR: feed the blob to the library the same way the reference harness
   * does so the PoC bytes map straight onto the parser. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve steering bytes from the TAIL so the head (sfnt header / GSUB table)
   * is left intact for the parser; give the fuzzer the whole range of these
   * fields (no clamping). */
  uint8_t flagbyte = 0;
  hb_codepoint_t seed_cps[8];
  unsigned n_seed = 0;

  if (size >= 1)
    flagbyte = data[size - 1];

  /* pull up to 8 codepoints from the next bytes, 2 bytes each */
  const size_t need = 1 + 2 * 8;
  if (size >= need)
  {
    const uint8_t *p = data + size - need;
    for (unsigned i = 0; i < 8; i++)
    {
      hb_codepoint_t cp = (hb_codepoint_t) ((p[2 * i] << 8) | p[2 * i + 1]);
      seed_cps[n_seed++] = cp;
    }
  }

  /* NEW ROUTE: drive the GSUB closure through the subset plan.  This reaches
   * _gsub_closure_glyphs_lookups_features / context_closure_recurse_lookups
   * via hb_subset_plan_create, which no accepted harness exercises. */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    bool drop_hints  = flagbyte & (1 << 0);
    bool retain_gids = flagbyte & (1 << 1);

    hb_subset_input_set_drop_hints (input, drop_hints);
    hb_subset_input_set_retain_gids (input, retain_gids);

    /* Make sure layout tables are NOT dropped, so the GSUB closure actually
     * runs during _populate_gids_to_retain. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

    hb_set_t *codepoints = hb_subset_input_unicode_set (input);

    /* A spread of ASCII + fuzzed codepoints to maximise the chance of mapping
     * some unicode to a real gid that enters a context lookup's coverage. */
    static const hb_codepoint_t base_text[] =
      { 'A','B','C','D','E','X','Y','Z','1','2','3','@','_','%','&',')' };
    for (unsigned i = 0; i < sizeof (base_text) / sizeof (base_text[0]); i++)
      hb_set_add (codepoints, base_text[i]);

    for (unsigned i = 0; i < n_seed; i++)
      hb_set_add (codepoints, seed_cps[i]);

    /* Also seed glyph ids directly (steers which coverage ranges the closure
     * walks). */
    hb_set_t *glyph_set = hb_subset_input_glyph_set (input);
    for (unsigned i = 0; i < n_seed; i++)
      hb_set_add (glyph_set, seed_cps[i] & 0xFFFFu);

    /* This is the deep call: it walks the whole subset plan, including the
     * GSUB lookup closure that reaches context_closure_recurse_lookups and
     * the CoverageFormat2 RangeRecord read. */
    hb_face_t *result = hb_subset (face, input);

    /* Access the produced blob so nothing is optimised away. */
    hb_blob_t *out = hb_face_reference_blob (result);
    unsigned int length = 0;
    const char *odata = hb_blob_get_data (out, &length);
    unsigned acc = 0;
    for (unsigned int i = 0; i < length; i++)
      if (odata[i]) acc++;
    (void) acc;
    hb_blob_destroy (out);

    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}