#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/* failing-alloc.c hook */
extern "C" int alloc_state;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  alloc_state = size;

  if (size < 8)
    return 0;

  /* The whole font body is the fuzzer-owned payload, exactly as the
   * reference harness maps bytes -> face.  This keeps the recorded PoC a
   * valid seed: (data,size) are handed to hb_blob_create unchanged. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve controlling field(s) from the front of the fuzz bytes.
   * These select which closure branches the subset plan exercises and
   * which glyphs seed the GSUB/GPOS closure walk that reaches the
   * RangeRecord/BEInt read.  Give libFuzzer the whole range -- no clamp. */
  uint8_t ctrl       = data[0];
  bool drop_hints    = ctrl & (1 << 0);
  bool retain_gids   = ctrl & (1 << 1);
  bool drop_gsub     = ctrl & (1 << 2);
  bool drop_gpos     = ctrl & (1 << 3);
  bool drop_gdef     = ctrl & (1 << 4);
  bool seed_glyphs   = ctrl & (1 << 5);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    hb_subset_input_set_drop_hints (input, drop_hints);
    hb_subset_input_set_retain_gids (input, retain_gids);

    /* By default GSUB/GPOS/GDEF are in the drop_tables set; deleting them
     * turns closure ON (close_over_gsub/gpos/gdef in _populate_gids_to_retain).
     * Use the carved bits to independently flip each so the fuzzer can reach
     * the GPOS twin of the bug as well as the GSUB PoC path. */
    hb_set_t *drops = hb_subset_input_drop_tables_set (input);
    if (!drop_gsub) hb_set_del (drops, HB_TAG ('G','S','U','B'));
    if (!drop_gpos) hb_set_del (drops, HB_TAG ('G','P','O','S'));
    if (!drop_gdef) hb_set_del (drops, HB_TAG ('G','D','E','F'));

    /* Seed the unicode / glyph closure with values carved from the tail of
     * the fuzz bytes.  Driving explicit glyph ids into _glyphset_gsub means
     * the closure walk starts from an attacker-chosen set, exercising more
     * RangeRecord::intersects iterations than the fixed ASCII seed does. */
    hb_set_t *unis   = hb_subset_input_unicode_set (input);
    hb_set_t *gids   = hb_subset_input_glyph_set (input);

    size_t payload_off = 1;
    /* Treat remaining bytes (except the font body which overlaps) as a
     * small list of 16-bit seeds taken from the very front region. */
    unsigned seeds = 8;
    for (unsigned i = 0; i < seeds; i++)
    {
      size_t o = payload_off + i * 2;
      if (o + 1 >= size) break;
      uint16_t v = (uint16_t) (data[o] | (data[o + 1] << 8));
      if (seed_glyphs)
        hb_set_add (gids, v);
      else
        hb_set_add (unis, v);
    }
    /* Always keep a couple of ASCII code points so the cmap closure has
     * something to resolve even on mostly-binary inputs. */
    hb_set_add (unis, 'A');
    hb_set_add (unis, 'Z');

    /* NEW ROUTE: call hb_subset_plan_create DIRECTLY (the anchored H8 site),
     * instead of going through hb_subset().  This reaches
     * _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features ->
     * hb_ot_layout_lookups_substitute_closure -> ContextFormat3::closure ->
     * context_closure_recurse_lookups -> RangeRecord::intersects -> BEInt
     * without the table-copying / _subset_table loop that hb_subset runs
     * afterwards, so the closure walk is driven on the raw carved sets. */
    hb_subset_plan_t *plan = hb_subset_plan_create (face, input);

    /* hb_subset_plan_destroy is NOT called by any accepted harness; use it
     * to cleanly release the plan so per-input work stays small and the
     * fixed build can run hundreds of iterations. */
    if (plan)
      hb_subset_plan_destroy (plan);

    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}