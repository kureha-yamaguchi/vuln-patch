#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"
#include "hb-ot-layout.h"

// H2 route: drive GSUB SingleSubst (and any) lookup closure directly through
//   hb_ot_layout_lookups_substitute_closure -> gsub.get_lookup(i).closure()
//     -> OT::closure -> hb_iter(this+coverage) -> RangeRecord/glyphArray read.
// We deliberately do NOT call hb_subset(): that would drag us through
// hb_subset_plan_create's prune_langsys stage which harbours an unrelated
// null-set crash. Calling the layout closure API directly keeps execution
// inside the Coverage-reading region named in the crash, not the subset
// teardown.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4) return 0;

  alloc_state = size; /* see src/failing-alloc.c */

  // The recorded PoC is a full sfnt whose GSUB contains contextual/coverage
  // data; we keep the reference harness's bytes-to-API mapping: the raw
  // (data,size) IS the font blob, no re-encoding, no length prefix.
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  // Collect all GSUB lookups and run substitute-closure over them. This is the
  // exact machinery _gsub_closure_glyphs_lookups_features invokes, but reached
  // without the subset plan's langsys pruning stage.
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
                                  HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr,
                                  lookups);

    // Seed glyphs: use the tail of the fuzz input as initial glyph ids so that
    // SingleSubst coverage filtering actually touches entries, and give the
    // fuzzer full control over which glyphs enter the closure.
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    {
      // carve a handful of glyph ids from the first bytes explicitly.
      unsigned n = data[0] & 0x1f;
      size_t off = 1;
      for (unsigned i = 0; i < n && off + 1 < size; i++, off += 2)
      {
        hb_codepoint_t g = (hb_codepoint_t) ((data[off] << 8) | data[off + 1]);
        hb_set_add (glyphs, g);
      }
    }

    // Main route: all-lookups substitute closure. Walks every GSUB lookup and
    // dispatches closure() -> OT::closure / Context closure -> Coverage read.
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    // Sibling entry: per-lookup closure (hb_ot_layout_lookup_substitute_closure)
    // is a different public driver into the same closure machinery; exercise
    // each collected lookup index individually so the fuzzer can reach a
    // malformed SingleSubst coverage through the single-lookup path too.
    {
      hb_set_t *glyphs2 = hb_set_create ();
      hb_set_set (glyphs2, glyphs);
      for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
        hb_ot_layout_lookup_substitute_closure (face, li, glyphs2);
      hb_set_destroy (glyphs2);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}