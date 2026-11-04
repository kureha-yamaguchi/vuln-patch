#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* The original crash sits inside the GSUB substitution-closure code reached
 * from hb_subset() -> hb_subset_plan_create() -> _populate_gids_to_retain()
 * -> _gsub_closure_glyphs_lookups_features() ->
 * hb_ot_layout_lookups_substitute_closure() -> ... -> ContextFormat3::closure
 * -> context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects -> BEInt<>::operator unsigned short (OOB read).
 *
 * The reference harness reaches that region only via the generic hb_subset()
 * path. To probe the SAME root cause along paths the generic driver doesn't
 * take, this harness ALSO drives the public layout-closure APIs directly:
 *   - hb_ot_layout_lookups_substitute_closure()  (whole-table, all lookups)
 *   - hb_ot_layout_lookup_substitute_closure()   (per-lookup entry point)
 * both of which thread through context_closure_recurse_lookups /
 * intersected_coverage_glyphs with glyph sets we control, and so can re-trigger
 * the out-of-bounds RangeRecord read with a wider variety of start states.
 */

extern "C" void
hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
                                         const hb_set_t *lookups,
                                         hb_set_t       *glyphs);

extern "C" void
hb_ot_layout_lookup_substitute_closure (hb_face_t    *face,
                                        unsigned int  lookup_index,
                                        hb_set_t     *glyphs);

static void
drive_layout_closures (hb_face_t *face, const uint8_t *data, size_t size)
{
  /* Collect all GSUB lookups and run the whole-table substitution closure.
   * This exercises hb_ot_layout_lookups_substitute_closure() ->
   * SubstLookup::dispatch -> ContextFormat3::closure ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr, lookups);

  /* Seed glyph set from the fuzz input so mutation can steer the closure
   * through differently-populated starting states. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  for (size_t i = 0; i + 1 < size; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
    hb_set_add (glyphs, g & 0xFFFFu);
    if (hb_set_get_population (glyphs) > 64) break;
  }
  /* Also add a few small, dense glyph ids to tickle range-based coverage. */
  for (hb_codepoint_t g = 1; g <= 8; g++)
    hb_set_add (glyphs, g);

  /* Whole-table closure with an explicit lookup set. */
  hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  /* Whole-table closure with the NULL-lookups path (iterate every lookup). */
  hb_set_t *glyphs2 = hb_set_create ();
  hb_set_set (glyphs2, glyphs);
  hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs2);
  hb_set_destroy (glyphs2);

  /* Per-lookup entry point for each collected lookup index — a sibling route
   * into the same closure machinery that the generic subset path does not
   * exercise individually. */
  {
    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookups, &li))
    {
      hb_set_t *per = hb_set_create ();
      hb_set_set (per, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, (unsigned int) li, per);
      hb_set_destroy (per);
    }
  }

  /* Brute a handful of likely-invalid/edge lookup indices too, in case the
   * closure machinery mishandles out-of-range indices along this path. */
  for (unsigned int li = 0; li < 16; li++)
  {
    hb_set_t *per = hb_set_create ();
    hb_set_set (per, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, li, per);
    hb_set_destroy (per);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);
}

static void
try_subset (hb_face_t *face, bool drop_layout, bool retain_gids,
            const hb_codepoint_t *text, int text_len)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_retain_gids (input, retain_gids);

  if (!drop_layout)
  {
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));
  }

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (int i = 0; i < text_len; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Keep the reference harness's bytes-to-API anchor: run hb_subset with the
   * GSUB/GPOS/GDEF layout tables retained, which is the exact path that drives
   * the recorded PoC into the closure code. */
  const hb_codepoint_t text[] =
  {
    'A','B','C','D','E','X','Y','Z','1','2',
    '3','@','_','%','&',')','*','$','!'
  };
  const int text_len = (int) (sizeof (text) / sizeof (text[0]));

  /* layout retained (the crashing configuration) */
  try_subset (face, /*drop_layout=*/false, /*retain_gids=*/false, text, text_len);
  try_subset (face, /*drop_layout=*/false, /*retain_gids=*/true,  text, text_len);

  /* Now diverge: drive the layout substitution-closure APIs directly, hitting
   * context_closure_recurse_lookups / intersected_coverage_glyphs /
   * RangeRecord::intersects along routes hb_subset's generic driver omits. */
  drive_layout_closures (face, data, size);

  /* Re-entrant use: a second subset after the direct closures, to catch any
   * state the closure left behind that a later subset trips over. */
  try_subset (face, /*drop_layout=*/false, /*retain_gids=*/false, text, text_len);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}