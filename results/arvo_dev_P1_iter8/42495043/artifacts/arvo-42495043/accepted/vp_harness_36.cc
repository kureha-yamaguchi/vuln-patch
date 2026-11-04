#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hb.h>
#include <hb-ot.h>

/* Public entry points declared in hb-ot.h:
 *   hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs)
 *   hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs)
 *   hb_ot_layout_collect_lookups (face, table_tag, ...)
 *
 * We drive the GSUB closure machinery directly, WITHOUT going through
 * hb_subset()/hb_subset_plan_create().  That keeps us out of the subset
 * plan's failing-allocator path (which produces the unrelated
 * hb_set_t::resize SEGV) and takes a genuinely different route into
 * OT::intersected_coverage_glyphs / Coverage::closure.
 *
 * Importantly we DO NOT touch alloc_state here, so the failing allocator
 * stays disabled and the done-lookups bookkeeping set allocations succeed;
 * any crash we reach is then the region's unchecked OOB coverage/RangeRecord
 * read, not an allocation-failure null-deref.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;

  /* The recorded PoC bytes ARE a full font blob; pass them straight through
   * to hb_face_create, exactly the way the reference harness turns bytes into
   * a face.  No re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  if (!blob)
    return 0;

  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob);
  if (!face)
    return 0;

  /* Carve a small set of controlling bytes from the tail of the input so the
   * fuzzer owns which glyphs seed the closure and which lookup index we drive.
   * Giving the fuzzer a wide, unclamped glyph range here is what lets the
   * Coverage iteration in OT::intersected_coverage_glyphs / OT::closure walk
   * over an under-bounded glyph array (the H4 sibling). */
  uint32_t seed_a = (uint32_t) data[size - 1]
                  | ((uint32_t) data[size - 2] << 8)
                  | ((uint32_t) data[size - 3] << 16)
                  | ((uint32_t) data[size - 4] << 24);

  /* ---- Route 1: lookups-substitute-closure over ALL collected lookups. ----
   * hb_ot_layout_collect_lookups + hb_ot_layout_lookups_substitute_closure
   * is the shaping/closure entry into _gsub closure that the subset plan also
   * uses, but reached directly (not via hb_subset), so the done-lookups
   * bookkeeping runs under the normal allocator. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_set_t *glyphs  = hb_set_create ();
    if (lookups && glyphs &&
        hb_set_allocation_successful (lookups) &&
        hb_set_allocation_successful (glyphs))
    {
      /* Seed the glyph set with a spread of glyph ids carved from the input,
       * including deliberately large/out-of-range values. */
      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, seed_a & 0xFFFFu);
      hb_set_add (glyphs, (seed_a >> 3) & 0xFFFFu);
      hb_set_add (glyphs, seed_a & 0xFFu);
      hb_set_add (glyphs, (seed_a >> 8) & 0x7Fu);

      hb_ot_layout_collect_lookups (face,
                                    HB_OT_TAG_GSUB,
                                    nullptr, nullptr, nullptr,
                                    lookups);

      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    }
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ---- Route 2: per-lookup substitute-closure. ----
   * hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs)
   * calls OT::SubstLookup::closure -> SingleSubst/Context closure -> the same
   * Coverage::closure / intersected_coverage_glyphs machinery, but one lookup
   * at a time, with a lookup index the fuzzer controls.  This public entry
   * point is NOT exercised via hb_subset, giving a distinct route into the
   * region and letting the fuzzer hit lookup indices the collect step would
   * never enumerate. */
  {
    /* Drive several fuzzer-chosen lookup indices, including values that may
     * exceed the real lookup count, to exercise bounds assumptions. */
    unsigned n = 6;
    for (unsigned k = 0; k < n; k++)
    {
      unsigned lookup_index =
        (unsigned) ((seed_a >> (k * 3)) & 0xFFu);
      /* mix in a couple of larger indices */
      if (k == 4) lookup_index = seed_a & 0xFFFFu;
      if (k == 5) lookup_index = (seed_a >> 7) & 0x3FFu;

      hb_set_t *glyphs = hb_set_create ();
      if (!glyphs || !hb_set_allocation_successful (glyphs))
      {
        hb_set_destroy (glyphs);
        continue;
      }

      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, (seed_a + k) & 0xFFFFu);
      hb_set_add (glyphs, ((seed_a >> 4) ^ (k * 131)) & 0xFFFFu);
      hb_set_add (glyphs, k + 1);

      hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);

      hb_set_destroy (glyphs);
    }
  }

  hb_face_destroy (face);
  return 0;
}