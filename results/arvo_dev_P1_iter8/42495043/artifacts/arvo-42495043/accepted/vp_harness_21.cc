#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb.h"
#include "hb-ot.h"

/* These public entry points live in hb-ot-layout.h which refuses direct
 * inclusion; hb-ot.h pulls them in. Declare the layout-closure APIs we use
 * via hb-ot.h (they are declared there transitively). */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Keep allocation working: do NOT touch alloc_state, so we never force a
   * wild-address SEGV inside closure bookkeeping. */

  if (size < 4) return 0;

  /* Build a face directly from the fuzzer bytes, exactly the way the
   * reference harness turns (data,size) into an hb_blob/hb_face so the
   * recorded PoC remains a valid seed. Use READONLY (the only mode the
   * fuzzer build exposes here). */
  hb_blob_t *blob = hb_blob_create((const char *) data, (unsigned) size,
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create(blob, 0);

  /* ROUTE: drive GSUB lookup closure DIRECTLY through the public shaping /
   * layout closure API, bypassing hb_subset entirely. This avoids the
   * subset-plan langsys/prune path (an unrelated subsystem) and never
   * forces allocation failures. The closure walks the same
   * ContextSubst/ChainContextSubst subtables -> context_closure_lookup ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
   * RangeRecord::intersects -> BEInt<unsigned short,2>::operator unsigned short.
   *
   * For H1 we want Context Format1/2 subtables to be exercised; the fuzzer's
   * mutations of the PoC (which already carries a GSUB table) will reshape the
   * SubstFormat byte and the RuleSet/ClassSet arrays. We seed the closure set
   * with fuzzer-controlled glyph ids so the per-record input[] coverages are
   * actually visited. */

  /* Collect the real GSUB lookup indices from the parsed face. */
  hb_set_t *lookups = hb_set_create();
  hb_ot_layout_collect_lookups(face,
                               HB_OT_TAG_GSUB,
                               nullptr,
                               nullptr,
                               nullptr,
                               lookups);

  /* Seed glyph set with fuzzer-carved glyph ids so coverage intersection is
   * non-trivial and the recurse path with seqIndex indexing is taken. Carve a
   * handful of 16-bit glyph ids from the head of the input (these drive which
   * glyphs are "active" during closure, shaping the recursion). */
  hb_set_t *glyphs = hb_set_create();
  {
    unsigned n = (unsigned) (size / 2);
    if (n > 64) n = 64;
    for (unsigned i = 0; i < n; i++) {
      unsigned v = (unsigned) data[i * 2] | ((unsigned) data[i * 2 + 1] << 8);
      hb_set_add(glyphs, (hb_codepoint_t) v);
    }
    /* Always include glyph 0 so closure has a starting point. */
    hb_set_add(glyphs, 0);
  }

  /* Drive the full-lookup-set closure: this is the whole-GSUB path, which
   * walks every lookup's subtable closure including Context Format1/2/3 and
   * ChainContext, reaching context_closure_recurse_lookups. */
  hb_ot_layout_lookups_substitute_closure(face, lookups, glyphs);

  /* Also drive single-lookup closure for each collected lookup index. This
   * uses the sibling public entry point hb_ot_layout_lookup_substitute_closure
   * with ONLY real, parsed lookup indices (never arbitrary fuzzer indices),
   * so we do not provoke the API-misuse SEGV. Re-entrant use over an
   * already-populated glyph set exercises the recursion machinery again. */
  {
    hb_codepoint_t idx = HB_SET_VALUE_INVALID;
    while (hb_set_next(lookups, &idx)) {
      hb_set_t *g2 = hb_set_create();
      hb_set_add(g2, 0);
      /* seed with a couple of fuzzer glyphs too */
      if (size >= 2)
        hb_set_add(g2, (hb_codepoint_t) ((unsigned) data[0] | ((unsigned) data[1] << 8)));
      hb_ot_layout_lookup_substitute_closure(face, (unsigned) idx, g2);
      hb_set_destroy(g2);
    }
  }

  hb_set_destroy(glyphs);
  hb_set_destroy(lookups);
  hb_face_destroy(face);
  hb_blob_destroy(blob);

  return 0;
}