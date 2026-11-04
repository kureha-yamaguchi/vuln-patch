#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hb.h>
#include <hb-ot.h>
#include <hb-subset.h>

/* see src/failing-alloc.c */
extern "C" {
extern int alloc_state;
}

#ifndef HB_OT_TAG_GSUB
#define HB_OT_TAG_GSUB HB_TAG('G','S','U','B')
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  alloc_state = (int) size;

  /* The whole (data,size) IS the font blob, exactly as the reference harness
   * maps it (no length prefix, no re-encoding) so the recorded PoC remains a
   * valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE ----------------------------------------------------------
   * Instead of the generic hb_subset()/full substitute_closure() path that the
   * accepted harnesses already walk, drive the GSUB closure region through:
   *   1) hb_ot_layout_collect_features   (uncovered public entry point)
   *   2) hb_ot_layout_collect_lookups    (to discover lookup indices)
   *   3) hb_ot_layout_lookup_substitute_closure  (per-single-lookup closure)
   * This reaches OT::closure -> context_closure_* -> intersected_coverage_glyphs
   * -> RangeRecord::intersects -> BEInt operator over CoverageFormat2, but via a
   * per-lookup entry path with a fuzzer-carved seed glyph set, not the subset
   * plan.
   * ------------------------------------------------------------------------- */

  /* Carve a seed glyph set from the tail of the buffer so libFuzzer controls
   * which glyphs are "active" entering the closure (non-empty set is required
   * to make Format2 coverage intersection do real work). */
  hb_set_t *seed = hb_set_create ();
  /* Always include notdef + a spread of glyph ids. */
  hb_set_add (seed, 0);
  for (unsigned i = 0; i + 1 < size && i < 64; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
    hb_set_add (seed, g);
  }
  /* Also seed a dense low range so Format2 range records are likely to intersect. */
  for (hb_codepoint_t g = 1; g < 32; g++)
    hb_set_add (seed, g);

  /* Collect feature indices (exercises the feature-collection entry point). */
  hb_set_t *features = hb_set_create ();
  hb_ot_layout_collect_features (face, HB_OT_TAG_GSUB,
                                 nullptr, nullptr, nullptr, features);
  (void) features;

  /* Collect every GSUB lookup index. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr, lookups);

  /* Walk each lookup through the single-lookup substitute closure, which drives
   * OT::Lookup::closure for exactly that lookup. We keep a fresh copy of the
   * seed each time so one lookup's output does not mask another's. */
  hb_codepoint_t lk = HB_SET_VALUE_INVALID;
  unsigned guard = 0;
  while (hb_set_next (lookups, &lk) && guard++ < 4096)
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);

    hb_ot_layout_lookup_substitute_closure (face, lk, glyphs);

    /* Metamorphic oracle: closure is idempotent on a single lookup's output.
     * Running the same single-lookup closure again over the already-closed set
     * must not shrink the set (closure only ever adds glyphs). If applying the
     * same lookup to its own fixpoint removes glyphs, the closure produced an
     * inconsistent result -- a real correctness violation true of any
     * implementation. */
    unsigned pop1 = hb_set_get_population (glyphs);
    hb_ot_layout_lookup_substitute_closure (face, lk, glyphs);
    unsigned pop2 = hb_set_get_population (glyphs);
    if (pop2 < pop1)
    {
      fprintf (stderr,
               "[oracle:closure-nonmonotone] lookup %u: population shrank %u -> %u\n",
               (unsigned) lk, pop1, pop2);
      std::abort ();
    }

    hb_set_destroy (glyphs);
  }

  /* Also exercise the all-lookups entry once with the carved seed (different
   * seed shape than the generic harnesses), so the ContextFormat3 recursion is
   * fed fuzzer-controlled active glyphs. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (lookups);
  hb_set_destroy (features);
  hb_set_destroy (seed);

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}