#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  alloc_state = size; /* see src/failing-alloc.c */

  /* Anchor: feed the raw bytes into a face exactly like the reference harness
     (same bytes-to-API mapping, no re-encoding, no length prefix). The recorded
     PoC is a valid seed for this. */
  hb_blob_t *blob = hb_blob_create((const char *)data, size,
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create(blob, 0);

  /* New route: drive GSUB substitute closure directly per-lookup via the public
     entry point hb_ot_layout_lookup_substitute_closure, seeding the glyph set
     from fuzz-controlled codepoints. This reaches OT::closure /
     context_closure_lookup / CoverageFormat2::intersected_coverage_glyphs /
     RangeRecord::intersects along a different path than the batch
     hb_ot_layout_lookups_substitute_closure or the hb_subset plan path. */

  /* Carve a seed glyph set from the leading fuzz bytes. Do NOT clamp to a
     "safe" range -- hand libFuzzer the whole 16-bit glyph id space so the
     intersection walk is exercised against arbitrary coverage ranges. */
  hb_set_t *seed = hb_set_create();
  {
    size_t n = size < 32 ? size : 32;
    for (size_t i = 0; i + 1 < n; i += 2) {
      hb_codepoint_t g = (hb_codepoint_t)((data[i] << 8) | data[i + 1]);
      hb_set_add(seed, g);
    }
    /* Always include notdef + a couple of common gids so the walk has work. */
    hb_set_add(seed, 0);
    hb_set_add(seed, 1);
    hb_set_add(seed, 2);
  }

  /* Collect all GSUB lookup indices (public API, a route-in used to enumerate
     lookups). */
  hb_set_t *lookups = hb_set_create();
  hb_ot_layout_collect_lookups(face, HB_OT_TAG_GSUB,
                               nullptr, nullptr, nullptr, lookups);

  /* Metamorphic reference: the full-set closure over ALL collected lookups.
     Any single-lookup closure result must be a subset of this (modulo the
     seed), for any correct implementation: closing over one lookup can only
     add glyphs that closing over all lookups would also add. */
  hb_set_t *full = hb_set_create();
  hb_set_union(full, seed);
  hb_ot_layout_lookups_substitute_closure(face, lookups, full);

  /* Choose a lookup index to drive individually, carved from fuzz bytes so the
     fuzzer can steer which lookup (and thus which Context/Coverage subtable)
     gets walked. */
  unsigned chosen = 0;
  if (size >= 4) {
    chosen = (unsigned)((data[size - 1] << 8) | data[size - 2]);
  }

  /* Walk each collected lookup individually through the public single-lookup
     entry point, and also probe the chosen (possibly out-of-range) index. */
  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next(lookups, &li);) {
    hb_set_t *one = hb_set_create();
    hb_set_union(one, seed);

    hb_ot_layout_lookup_substitute_closure(face, (unsigned)li, one);

    /* Oracle: every glyph produced by the single-lookup closure (that was not
       part of the seed) must also appear in the all-lookups closure. A
       violation means the closure machinery produced an out-of-set glyph for a
       single lookup that the batch walk did not -- a semantic divergence not
       caught by any sanitizer. */
    for (hb_codepoint_t g = HB_SET_VALUE_INVALID; hb_set_next(one, &g);) {
      if (hb_set_has(seed, g)) continue;
      if (!hb_set_has(full, g)) {
        fprintf(stderr,
                "[oracle:gsub-closure-subset] single-lookup %u produced glyph "
                "%u absent from all-lookups closure\n",
                (unsigned)li, (unsigned)g);
        std::abort();
      }
    }

    hb_set_destroy(one);
  }

  /* Drive the fuzzer-chosen index too (may be out of range -- the public API
     must tolerate it; this is a distinct call pattern from the enumerated
     loop). */
  {
    hb_set_t *one = hb_set_create();
    hb_set_union(one, seed);
    hb_ot_layout_lookup_substitute_closure(face, chosen, one);
    hb_set_destroy(one);
  }

  hb_set_destroy(full);
  hb_set_destroy(lookups);
  hb_set_destroy(seed);
  hb_face_destroy(face);
  hb_blob_destroy(blob);
  return 0;
}