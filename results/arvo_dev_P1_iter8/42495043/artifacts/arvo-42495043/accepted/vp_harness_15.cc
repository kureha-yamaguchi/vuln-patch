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

/* H8 route: drive hb_subset() with GDEF close-over enabled so that
 * _populate_gids_to_retain -> _collect_layout_variation_indices walks
 * the GDEF/GPOS Coverage / ItemVariationStore structures (the same
 * RangeRecord / intersects idioms as the recorded PoC's CoverageFormat2
 * path, but reached from a different table through the variation-index
 * collection pass instead of the GSUB context-closure recurse helper).
 *
 * The fuzz bytes are passed to the library EXACTLY as the reference
 * harness does: hb_blob_create over (data,size), then hb_face_create.
 * This keeps the recorded PoC a valid seed (it already carries GDEF /
 * GPOS / OS/2 tables in its first bytes).
 *
 * To steer away from the already-reported, unrelated langsys-pruning
 * SEGV in the GSUB closure/prune stage, we DROP GSUB (so
 * _gsub_closure_glyphs_lookups_features and its prune_langsys chain
 * are not driven) while KEEPING GDEF and GPOS, which is precisely the
 * combination that forces the GDEF variation-index collection path.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a few controlling bits from the input so the fuzzer can steer
   * option flags and which codepoints seed the glyph set (closure depth
   * / selected glyphs feed into the variation-index collection). */
  uint8_t ctl = data[0];
  bool retain_gids = ctl & (1 << 0);
  bool drop_hints  = ctl & (1 << 1);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    hb_subset_input_set_drop_hints (input, drop_hints);
    hb_subset_input_set_retain_gids (input, retain_gids);

    /* Keep GDEF and GPOS present so close_over_gdef / close_over_gpos
     * are true and the variation-index collection runs.  Explicitly
     * DROP GSUB to avoid the unrelated GSUB prune_langsys SEGV path. */
    hb_set_t *drop = hb_subset_input_drop_tables_set (input);
    hb_set_add (drop, HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (drop, HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (drop, HB_TAG ('G', 'D', 'E', 'F'));

    /* Seed the unicode set from fuzz bytes so the glyph closure (which
     * selects which glyphs the variation-index collection visits) is
     * driven by the input rather than fixed. */
    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    size_t off = 1;
    unsigned added = 0;
    while (off + 2 <= size && added < 64)
    {
      hb_codepoint_t cp = (hb_codepoint_t) (data[off] | (data[off + 1] << 8));
      hb_set_add (codepoints, cp);
      off += 2;
      added++;
    }
    /* Always seed a few ASCII glyphs too, as the reference harness does,
     * to keep the closure non-trivial. */
    static const hb_codepoint_t text[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
    for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
      hb_set_add (codepoints, text[i]);

    /* This is the anchored call: hb_subset -> hb_subset_plan_create ->
     * _populate_gids_to_retain -> _collect_layout_variation_indices. */
    hb_face_t *result = hb_subset (face, input);

    {
      hb_blob_t *rblob = hb_face_reference_blob (result);
      unsigned int length;
      const char *rdata = hb_blob_get_data (rblob, &length);
      unsigned int bytes_count = 0;
      for (unsigned int i = 0; i < length; ++i)
	if (rdata[i]) ++bytes_count;
      assert (bytes_count || !length);
      hb_blob_destroy (rblob);
    }

    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}