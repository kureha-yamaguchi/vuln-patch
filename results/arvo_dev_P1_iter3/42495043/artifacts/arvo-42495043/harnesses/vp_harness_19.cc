#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"

#include "hb-subset.h"
#include "hb-ot.h"

/* alloc_state lives in src/failing-alloc.c, declared via hb-fuzzer.hh */

/*
 * H2: drive the SingleSubstFormat coverage iteration in
 * hb-ot-layout-gsub-table.hh (OT::closure) via the public closure API.
 *
 * Route in: hb_ot_layout_lookups_substitute_closure (public, declared in
 * hb-ot-layout.h / hb-ot.h) calls gsub.get_lookup(i).closure() for every
 * lookup in the GSUB table, which walks each subtable's coverage table with
 * the same unchecked BEInt<uint16> reads as the context-closure path.
 *
 * We seed the OUT glyph set from the fuzz bytes so the coverage filter has
 * live glyphs to intersect with, then re-run the closure a few times to
 * exercise re-entrant / repeated use.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve some glyph ids to seed the closure's working set from the tail
   * of the input, letting the fuzzer control which glyphs intersect the
   * coverage tables. Give the fuzzer the whole range (no clamping). */
  hb_codepoint_t seeds[32];
  unsigned n_seeds = 0;
  {
    size_t avail = size / 2;
    if (avail > 32) avail = 32;
    for (size_t i = 0; i < avail; i++)
    {
      unsigned idx = size - 1 - 2 * i;
      if (idx < 1) break;
      uint16_t g = (uint16_t) ((data[idx] << 8) | data[idx - 1]);
      seeds[n_seeds++] = (hb_codepoint_t) g;
    }
  }

  /* Path A: closure over a specific set of lookup indices carved from the
   * input, so the fuzzer can steer which GSUB lookups get walked. */
  {
    hb_set_t *lookups = hb_set_create ();
    unsigned n_lookups = (size >= 1) ? (data[0] % 24) + 1 : 4;
    for (unsigned i = 0; i < n_lookups; i++)
    {
      hb_codepoint_t li = i;
      if (i < size) li = data[i];
      hb_set_add (lookups, li);
    }

    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < n_seeds; i++)
      hb_set_add (glyphs, seeds[i]);
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Path B: closure over ALL lookups (lookups == nullptr), walking every
   * GSUB subtable's coverage. */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < n_seeds; i++)
      hb_set_add (glyphs, seeds[i]);
    hb_set_add (glyphs, 0);

    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (glyphs);
  }

  /* Path C: single-lookup closure entry point, iterating lookup indices
   * carved from the input — a different public route into OT::closure. */
  {
    unsigned n = (size >= 2) ? (data[1] % 32) + 1 : 8;
    for (unsigned i = 0; i < n; i++)
    {
      hb_codepoint_t li = i;
      if (i + 1 < size) li = data[i + 1];

      hb_set_t *glyphs = hb_set_create ();
      for (unsigned j = 0; j < n_seeds; j++)
        hb_set_add (glyphs, seeds[j]);
      hb_set_add (glyphs, 0);

      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

      hb_set_destroy (glyphs);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}