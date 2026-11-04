#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Public layout API we drive directly — this is the H5 route:
 * hb_ot_layout_lookups_substitute_closure, reached NOT through the
 * subset plan (which also drags in langsys pruning), but through the
 * GSUB-closure layout entry points. */
extern "C" {
extern void
hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
                                         const hb_set_t *lookups,
                                         hb_set_t       *glyphs);
extern void
hb_ot_layout_lookup_substitute_closure (hb_face_t    *face,
                                        unsigned int  lookup_index,
                                        hb_set_t     *glyphs);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least a plausible sfnt header plus some control bytes. */
  if (size < 16)
    return 0;

  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes-to-API mapping as the reference harness: hand the raw
   * fuzz bytes straight to the blob/face constructors. The PoC is a
   * complete font body with a GSUB table, so this keeps it a valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve closure-controlling values from the tail of the input so the
   * fuzzer owns them independently of the GSUB table body. These select
   * which glyphs seed the closure (what cur_intersected_glyphs ends up
   * holding) and which lookup indices get driven — i.e. the exact state
   * that context_closure_recurse_lookups walks over RangeRecord arrays. */
  const uint8_t *tail = data + size;

  /* 1) Collect GSUB lookups via the public collector. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
                                HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr,
                                lookups);

  /* 2) Build the glyph set to close over. Seed from carved bytes so the
   * fuzzer controls the initial glyph population that intersects the
   * Coverage/RangeRecord tables. Do NOT clamp these — give the full
   * range so under-bounded Coverage arrays are read against arbitrary
   * glyph ids. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0); /* .notdef, always present */

  /* Pull up to 16 16-bit glyph ids from the tail of the buffer. */
  unsigned avail = (unsigned) (size >= 32 ? 32 : size);
  const uint8_t *g = tail - avail;
  for (unsigned i = 0; i + 1 < avail; i += 2)
  {
    hb_codepoint_t gid = (hb_codepoint_t) ((g[i] << 8) | g[i + 1]);
    hb_set_add (glyphs, gid);
  }

  /* 3) ROUTE A — the all-lookups closure over the collected set.
   * This drives hb_ot_layout_lookups_substitute_closure ->
   * SubstLookup::closure -> Context*::closure ->
   * context_closure_lookup -> context_closure_recurse_lookups ->
   * intersected_coverage_glyphs -> RangeRecord::intersects, which is
   * the H5 path to the OOB BEInt read. */
  hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  /* 4) ROUTE B — single-lookup closure driven by a carved lookup index,
   * exercising hb_ot_layout_lookup_substitute_closure (a distinct public
   * entry that walks the same closure machinery for one lookup). Let the
   * fuzzer pick the index freely from the input head. */
  {
    unsigned lookup_index = (unsigned) ((data[0] << 8) | data[1]);
    hb_set_t *glyphs2 = hb_set_create ();
    hb_set_add (glyphs2, 0);
    /* reseed with a few carved glyphs */
    for (unsigned i = 2; i + 1 < 10 && i + 1 < size; i += 2)
    {
      hb_codepoint_t gid = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add (glyphs2, gid);
    }
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs2);
    hb_set_destroy (glyphs2);
  }

  /* 5) ROUTE C — re-entrant / repeated closure: drive every collected
   * lookup individually, which pushes different cur_intersected_glyphs
   * states into the recurse machinery and varies closure recursion
   * depth across the same subtables. */
  {
    hb_set_t *glyphs3 = hb_set_create ();
    hb_set_add (glyphs3, 0);
    for (unsigned i = 0; i + 1 < avail; i += 2)
    {
      hb_codepoint_t gid = (hb_codepoint_t) ((g[i] << 8) | g[i + 1]);
      hb_set_add (glyphs3, gid);
    }
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, (unsigned) li, glyphs3);
    hb_set_destroy (glyphs3);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}