#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Public declaration for the layout closure entry point we drive directly.
   This is the OTHER public caller of the same GSUB closure machinery that
   the subset path uses, so it opens a new route into
   CoverageFormat2::intersected_coverage_glyphs / RangeRecord::intersects. */
extern "C" void
hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
                                         const hb_set_t *lookups,
                                         hb_set_t       *glyphs /* OUT */);

extern "C" void
hb_ot_layout_collect_lookups (hb_face_t *face,
                              hb_tag_t table_tag,
                              const hb_tag_t *scripts,
                              const hb_tag_t *languages,
                              const hb_tag_t *features,
                              hb_set_t *lookup_indexes /* OUT */);

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* The failing-alloc harness mechanism: sizes a budget for hb_malloc so
     that try_make_writable paths behave the same as in the recorded PoC. */
  alloc_state = size;

  if (size < 8) return 0;

  /* Keep the PoC's bytes-to-API mapping intact: the whole (data,size) buffer
     is the font blob, exactly as the reference harness constructs it. The
     recorded PoC seed therefore remains a valid seed for this harness. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: drive GSUB closure through the layout public API ---- */
  /* This path (hb_ot_layout_lookups_substitute_closure) is the sibling
     public caller of the same closure helper that the subset path reaches.
     It walks the same ContextFormat3 -> context_closure_recurse_lookups ->
     intersected_coverage_glyphs -> CoverageFormat2::intersected_coverage_glyphs
     -> RangeRecord::intersects chain, over the fuzzer-controlled Coverage /
     RangeRecord arrays, without going through hb_subset_plan_create. */
  {
    /* Carve a seed glyph set from the leading fuzz bytes so the closure has
       live glyphs to intersect against (empty sets short-circuit intersects).
       Give libFuzzer the whole 16-bit range for the seed glyphs. */
    hb_set_t *glyphs = hb_set_create ();

    unsigned seed_count = (unsigned) (data[0] & 0x0f) + 1;
    for (unsigned i = 0; i < seed_count && (size_t) (1 + i * 2 + 1) < size; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[1 + i * 2] << 8) |
                                           data[1 + i * 2 + 1]);
      hb_set_add (glyphs, g);
    }
    /* Always include a couple of common gids so single-/context-subst
       coverage filters are more likely to intersect. */
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 3);

    /* Collect the real GSUB lookup indices from the (possibly corrupt) face;
       this also opens hb_ot_layout_collect_lookups as a fresh route. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    /* First: closure restricted to the collected lookups. */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    /* Second: closure over ALL lookups (lookups == nullptr path), which
       exercises every GSUB subtable including ContextFormat3 / Coverage2
       regardless of script/feature reachability. */
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (lookups);
    hb_set_destroy (glyphs);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}