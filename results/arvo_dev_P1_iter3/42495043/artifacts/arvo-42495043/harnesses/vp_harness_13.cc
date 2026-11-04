#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive the SingleSubstFormat coverage iteration (OT::closure in
 * hb-ot-layout-gsub-table.hh) via the public
 * hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure
 * entry points, rather than through the subset planner's context-closure path.
 *
 * Root cause: the closure/intersect code walks a coverage table's
 * RangeRecord/glyphArray trusting the table-declared count without re-validating
 * it against the sanitized blob extent, letting a 2-byte BEInt read run past the
 * heap buffer. This harness reaches the same unchecked coverage read through a
 * different public call chain.
 *
 * ANCHOR: the main (data,size) is passed to hb_blob_create / hb_face_create
 * exactly as the reference harness does, so the recorded PoC stays a valid seed.
 * EXPLORE: we then invoke substitute-closure over a glyph set carved from the
 * fuzz bytes (counts/values unclamped) to drive SingleSubst coverage walks.
 */

static void
run_substitute_closure (hb_face_t *face, const uint8_t *data, size_t size)
{
  /* Build a seed glyph set from fuzz-controlled bytes. Give libFuzzer the whole
   * range of glyph ids so malformed coverage tables are exercised. */
  hb_set_t *seed = hb_set_create ();

  /* Carve a count from the first bytes, then seed glyph ids from the payload. */
  unsigned n = 0;
  if (size >= 2)
    n = (unsigned) data[0] | ((unsigned) data[1] << 8);

  /* Always ensure a couple of entries so the closure has something to walk. */
  hb_set_add (seed, 0);
  for (unsigned i = 0; i < n && (2 + i * 2 + 1) < size; i++)
  {
    unsigned g = (unsigned) data[2 + i * 2] | ((unsigned) data[2 + i * 2 + 1] << 8);
    hb_set_add (seed, g);
  }
  /* A few fixed glyphs to broaden coverage hits. */
  for (hb_codepoint_t g = 0; g < 32; g++)
    hb_set_add (seed, g);

  /* 1) Whole-GSUB substitute closure (all lookups). */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* 2) Collected-lookups substitute closure (the subset-planner path). */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* 3) Per-lookup substitute closure: drives each lookup's subtables
   *    (including SingleSubst) through OT::closure individually. Lookup indices
   *    are partly fuzz-controlled and partly swept. */
  {
    unsigned base = 0;
    if (size >= 4)
      base = (unsigned) data[2] | ((unsigned) data[3] << 8);

    for (unsigned k = 0; k < 64; k++)
    {
      unsigned lookup_index = base + k;
      hb_set_t *glyphs = hb_set_create ();
      hb_set_union (glyphs, seed);
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
      hb_set_destroy (glyphs);
    }
  }

  hb_set_destroy (seed);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  run_substitute_closure (face, data, size);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}