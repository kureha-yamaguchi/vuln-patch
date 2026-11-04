#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive OT::closure (SingleSubstFormat coverage iteration) via the
 * public API hb_ot_layout_lookups_substitute_closure.
 *
 * This walks gsub.get_lookup(i).closure() over every lookup, which iterates
 * '(this+coverage)' and reads the coverage RangeRecord/glyphArray BEInt
 * fields without re-validating them against the blob extent — the same
 * unchecked coverage read as the recorded crash, reached from a different
 * entry point than the subset planner's context-closure path.
 *
 * We seed the OUT glyph set from fuzz-controlled bytes so the coverage
 * filter / closure recursion is actually exercised with live glyph ids.
 */

static void
try_substitute_closure (hb_face_t *face,
			const hb_codepoint_t glyph_seed[],
			unsigned seed_count,
			const uint8_t *lookup_bytes,
			unsigned lookup_byte_count)
{
  /* Variant A: closure over ALL lookups (lookups == nullptr path). */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs, glyph_seed[i]);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Variant B: closure over an explicit, fuzz-chosen set of lookup indices.
     The lookup indices are carved from the input so libFuzzer can steer
     which SubstLookup subtables get their coverage walked. */
  {
    hb_set_t *lookups = hb_set_create ();
    for (unsigned i = 0; i + 1 < lookup_byte_count; i += 2)
    {
      unsigned idx = (unsigned) lookup_bytes[i] | ((unsigned) lookup_bytes[i + 1] << 8);
      hb_set_add (lookups, idx);
    }
    /* Always include a couple of low indices so near-empty inputs still
       drive at least some lookups. */
    hb_set_add (lookups, 0);
    hb_set_add (lookups, 1);

    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < seed_count; i++)
      hb_set_add (glyphs, glyph_seed[i]);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Variant C: per-lookup substitute closure, exercising the single-lookup
     public entry point over a range of fuzz-controlled indices. */
  {
    for (unsigned i = 0; i + 1 < lookup_byte_count && i < 64; i += 2)
    {
      unsigned idx = (unsigned) lookup_bytes[i] | ((unsigned) lookup_bytes[i + 1] << 8);
      hb_set_t *glyphs = hb_set_create ();
      for (unsigned j = 0; j < seed_count; j++)
	hb_set_add (glyphs, glyph_seed[j]);
      hb_ot_layout_lookup_substitute_closure (face, idx, glyphs);
      hb_set_destroy (glyphs);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes-to-API mapping as the reference harness: the whole buffer is
     the font blob, no length prefix, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* A broad glyph seed so the coverage filter in OT::closure has live
     glyphs to intersect against. Mix a fixed spread with fuzz-derived ids. */
  hb_codepoint_t glyph_seed[32];
  unsigned seed_count = 0;

  static const hb_codepoint_t fixed[] =
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 20, 50, 100, 255, 256 };
  for (unsigned i = 0; i < sizeof (fixed) / sizeof (fixed[0]); i++)
    glyph_seed[seed_count++] = fixed[i];

  /* Pull a handful of glyph ids directly from the tail of the input. */
  for (unsigned i = 0; i + 1 < size && seed_count < 32; i += 2)
  {
    if (seed_count >= 32) break;
    unsigned off = (unsigned) (size - 2 - i);
    hb_codepoint_t g = (hb_codepoint_t) data[off] | ((hb_codepoint_t) data[off + 1] << 8);
    glyph_seed[seed_count++] = g;
    /* Avoid walking off the start of the buffer. */
    if (off < 2) break;
  }

  /* Use the leading bytes as the pool of lookup indices to explore. */
  const uint8_t *lookup_bytes = data;
  unsigned lookup_byte_count = (unsigned) (size > 128 ? 128 : size);

  try_substitute_closure (face, glyph_seed, seed_count,
			  lookup_bytes, lookup_byte_count);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}