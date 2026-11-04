#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb.h"
#include "hb-ot.h"
#include "hb-subset.h"

/* H1: OT::context_closure_recurse_lookups via GSUB context subtable closure.
 *
 * New route: instead of hb_subset() (which drops into the subset-plan
 * langsys/gpos pruning stages that host an unrelated crash), we drive the
 * GSUB substitution-closure machinery DIRECTLY through the public
 * hb_ot_layout_lookups_substitute_closure() / hb_ot_layout_lookup_substitute_closure()
 * entry points declared in <hb-ot.h>.  That is the exact caller chain that
 * reaches context_closure_lookup -> context_closure_recurse_lookups ->
 * intersected_coverage_glyphs -> RangeRecord::intersects, but without
 * entering hb_subset_plan_create's pruning path.
 *
 * The recorded PoC maps bytes-to-API the same way the reference harness does:
 * the whole (data,size) buffer is the font blob.  We keep that mapping so the
 * seed remains valid, then diverge into the closure entry points.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;

  /* see src/failing-alloc.c : lets the allocator fail to exercise the
   * try_make_writable() path that sized the OOB-read memory. */
  extern unsigned int alloc_state;
  alloc_state = (unsigned int) size;

  /* Same construction as the reference harness: the entire buffer is the font.
   * READONLY so the sanitizer bound is the real blob length -> an OOB read of
   * a RangeRecord past the sanitized extent is caught. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, (unsigned) size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a couple of fuzzer-owned control values from the head of the input.
   * These steer which lookups we drive and which glyphs seed the closure, so
   * the fuzzer can push the context subtable's inputCount / sequenceIndex /
   * Coverage arrays out of bounds without us clamping them. */
  uint32_t ctrl = (uint32_t) data[0]
		| ((uint32_t) data[1] << 8)
		| ((uint32_t) data[2] << 16)
		| ((uint32_t) data[3] << 24);

  /* Seed-glyph set: give the closure some live glyphs so intersects() over
   * the (possibly under-bounded) Coverage/RangeRecord arrays actually runs. */
  hb_set_t *glyphs = hb_set_create ();
  if (glyphs)
  {
    /* glyph 0 (.notdef) is always meaningful for closure. */
    hb_set_add (glyphs, 0);
    /* a spread of fuzzer-chosen glyphs to maximise intersection coverage. */
    for (unsigned i = 0; i < 8; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((ctrl >> (i * 3)) & 0xFFFFu);
      hb_set_add (glyphs, g);
    }
  }

  /* Route A: collect all GSUB lookups and drive the whole set through
   * hb_ot_layout_lookups_substitute_closure().  This re-enters
   * context_closure_recurse_lookups for every context/chain-context lookup
   * the font declares, which is exactly H1's variant (Format1/Format2 context
   * subtables feed different intersected_glyphs_func / data pointers but share
   * the seqIndex > inputCount off-by-one and input[seqIndex-1] indexing). */
  hb_set_t *lookups = hb_set_create ();
  if (lookups && glyphs)
  {
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
  }

  /* Route B: drive individual lookups through the single-lookup public entry
   * point hb_ot_layout_lookup_substitute_closure() — a different public API
   * that no accepted harness exercises.  We pick a fuzzer-controlled lookup
   * index plus a small window of indices so mutation can hit the exact
   * context lookup whose Coverage/RangeRecord arrays are under-bounded. */
  if (glyphs)
  {
    unsigned base = ctrl & 0xFFu;
    for (unsigned k = 0; k < 4; k++)
    {
      unsigned lookup_index = base + k;
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
    }
  }

  if (lookups) hb_set_destroy (lookups);
  if (glyphs) hb_set_destroy (glyphs);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}