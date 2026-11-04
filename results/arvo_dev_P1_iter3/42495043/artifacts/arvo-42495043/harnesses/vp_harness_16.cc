#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive the SingleSubstFormat coverage iteration (OT::closure in
 * hb-ot-layout-gsub-table.hh) through the public layout-closure API
 * hb_ot_layout_lookups_substitute_closure (and its per-lookup sibling
 * hb_ot_layout_lookup_substitute_closure).
 *
 * These are the other callers of the coverage intersect/iteration code that
 * reads BEInt<unsigned short> RangeRecord/glyphArray fields without
 * re-validating them against the blob extent. We seed the closure set with
 * fuzz-controlled glyph ids so that '(this+coverage)' iteration and the
 * parent_active_glyphs filter are exercised against a malformed coverage
 * table.
 *
 * The main input (data, size) is passed to hb_blob_create / hb_face_create
 * exactly as the reference harness does, so the recorded PoC is a valid seed.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a handful of glyph ids from the tail of the input to seed the
   * closure with active glyphs. Give the fuzzer the full value range so the
   * coverage filter / intersect sees attacker-controlled glyph ids. */
  hb_codepoint_t seeds[8];
  unsigned seed_count = 0;
  if (size >= sizeof (seeds))
  {
    const uint8_t *p = data + size - sizeof (seeds);
    for (unsigned i = 0; i < 8; i++)
    {
      uint16_t g = (uint16_t) (p[i * 2] | (p[i * 2 + 1] << 8));
      /* 2-byte values only; 0..0xFFFF matches GSUB glyph id space. */
      seeds[seed_count++] = g;
    }
  }
  else
  {
    /* Minimal fallback seed so closure still iterates coverage. */
    seeds[seed_count++] = 0;
    seeds[seed_count++] = 1;
  }

  /* Route 1: collect GSUB lookups then run the whole-set closure. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookups);

    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs, seeds[i]);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Route 2: whole-table closure (lookups == nullptr path). */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs, seeds[i]);

    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (glyphs);
  }

  /* Route 3: per-lookup substitute closure entry point, exercising each
   * declared GSUB lookup individually with a fresh seeded glyph set. The
   * lookup index is derived from the fuzz input and not clamped to a known
   * valid range. */
  {
    unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
    unsigned max_iter = lookup_count ? lookup_count : 1;
    /* Also probe one fuzz-chosen (possibly out-of-range) index. */
    unsigned fuzz_index = 0;
    if (size >= 2)
      fuzz_index = (unsigned) (data[0] | (data[1] << 8));

    for (unsigned li = 0; li < max_iter; li++)
    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < seed_count; i++)
	hb_set_add (glyphs, seeds[i]);

      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

      hb_set_destroy (glyphs);
    }

    {
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned i = 0; i < seed_count; i++)
	hb_set_add (glyphs, seeds[i]);

      hb_ot_layout_lookup_substitute_closure (face, fuzz_index, glyphs);

      hb_set_destroy (glyphs);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}