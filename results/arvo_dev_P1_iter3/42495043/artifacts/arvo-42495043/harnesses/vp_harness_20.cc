#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive OT::closure (SingleSubstFormat coverage iteration) via
 * the public substitution-closure API hb_ot_layout_lookups_substitute_closure.
 *
 * Root cause: the closure code walks (this+coverage) and reads the coverage
 * RangeRecord / glyphArray BEInt<uint16> fields trusting the table-declared
 * count without re-validating against the sanitized blob extent. A lie-count
 * or truncated coverage array overreads the heap buffer.
 *
 * The reference harness builds an hb_face_t over (data,size) via hb_blob /
 * hb_face_create and feeds the whole buffer to hb_subset. We keep that
 * bytes->face mapping (so the recorded PoC remains a valid seed), but instead
 * of (or in addition to) running the subset planner, we call the substitute
 * closure entry points directly with fuzz-carved lookup indices and a
 * fuzz-seeded glyph set, so OT::SubstLookup::closure -> SingleSubstFormat
 * closure -> coverage iteration is exercised on every declared lookup.
 */

static void
seed_glyphs (hb_set_t *glyphs, const uint8_t *seed, size_t seed_len)
{
  hb_set_add (glyphs, 0);
  /* Seed with glyph ids carved from the fuzz bytes so coverage filtering
   * has something to intersect against; give the fuzzer the full range. */
  for (size_t i = 0; i + 1 < seed_len; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) (seed[i] | (seed[i + 1] << 8));
    hb_set_add (glyphs, g);
  }
  /* A few common ASCII-ish glyph ids too. */
  for (hb_codepoint_t g = 1; g < 16; g++)
    hb_set_add (glyphs, g);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- Route 1: close over ALL GSUB lookups at once (lookups == nullptr
   *     path drives gsub.get_lookup(i).closure for every lookup). This walks
   *     every SingleSubst/Context coverage table in the font. --- */
  {
    hb_set_t *glyphs = hb_set_create ();
    seed_glyphs (glyphs, data, size);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* --- Route 2: collect lookup indices via the public collector, then close
   *     over that specific set (lookups != nullptr path). --- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    seed_glyphs (glyphs, data, size);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* --- Route 3: drive the single-lookup closure for fuzz-carved lookup
   *     indices directly, including out-of-nominal-range indices so the
   *     coverage read is reached for a specific (possibly malformed) lookup.
   *     Lookup indices carved from the first bytes, unclamped. --- */
  {
    unsigned n = size >= 1 ? (data[0] & 0x1f) + 1 : 1;
    for (unsigned k = 0; k < n; k++)
    {
      unsigned base = 1 + k * 2;
      unsigned lookup_index;
      if (base + 1 < size)
	lookup_index = (unsigned) (data[base] | (data[base + 1] << 8));
      else
	lookup_index = k;

      hb_set_t *glyphs = hb_set_create ();
      seed_glyphs (glyphs, data, size);
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
      hb_set_destroy (glyphs);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}