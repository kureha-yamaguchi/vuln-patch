#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include <hb-ot.h>

#include <cstdint>
#include <cstddef>

// H1: drive GSUB context-closure (ContextFormat1/2 reachable) through the
// SINGLE-lookup public entry hb_ot_layout_lookup_substitute_closure, seeding
// each lookup with a fuzzer-chosen glyph set. This is a distinct route from the
// subset / plural-closure paths the accepted harnesses walk: it enumerates the
// GSUB lookups and invokes per-lookup closure directly, with fuzzer-owned seed
// glyphs, so the context_closure_recurse_lookups machinery sees arbitrary
// cur_intersected / active glyph state rather than the subset-plan's.

static void run_single_lookup_closures (hb_face_t *face,
                                        const uint8_t *seeds, size_t nseeds)
{
  hb_set_t *lookups = hb_set_create ();
  if (!lookups) return;

  // Collect GSUB lookup indices via the public API.
  hb_ot_layout_collect_lookups (face,
                                HB_OT_TAG_GSUB,
                                nullptr,
                                nullptr,
                                nullptr,
                                lookups);

  // Build a fuzzer-owned seed glyph set. These codepoints become the active
  // glyph set that drives the coverage/range intersection inside closure.
  hb_set_t *seed_glyphs = hb_set_create ();
  if (!seed_glyphs) { hb_set_destroy (lookups); return; }

  // Always include notdef plus a range so intersection has something to chew.
  hb_set_add (seed_glyphs, 0);
  for (size_t i = 0; i < nseeds; i++)
  {
    // 16-bit glyph ids carved two bytes at a time.
    if (i + 1 < nseeds)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((seeds[i] << 8) | seeds[i + 1]);
      hb_set_add (seed_glyphs, g & 0xFFFFu);
    }
    else
      hb_set_add (seed_glyphs, (hb_codepoint_t) seeds[i]);
  }

  // Iterate each collected lookup and invoke the single-lookup closure
  // entry point. This reaches SubstLookup::closure -> Context* closure ->
  // context_closure_lookup -> context_closure_recurse_lookups for any GSUB
  // context subtable (Format1/2/3), which is the H1 site.
  hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
  unsigned guard = 0;
  while (hb_set_next (lookups, &lookup_index) && guard++ < 4096)
  {
    // Fresh output set per lookup so each closure call starts from the seed.
    hb_set_t *out = hb_set_create ();
    if (!out) break;
    hb_set_union (out, seed_glyphs);

    hb_ot_layout_lookup_substitute_closure (face, lookup_index, out);

    hb_set_destroy (out);
  }

  hb_set_destroy (seed_glyphs);
  hb_set_destroy (lookups);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  // Same bytes-to-API mapping as the reference harness: the whole (data,size)
  // IS the sfnt blob. Keep the PoC a valid seed.
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  // Carve a seed region from the tail of the input (leaving the head intact as
  // the font container the fuzzer mutates), giving libFuzzer control over the
  // glyph set that drives the context closure intersection.
  const uint8_t *seeds = data;
  size_t nseeds = size;
  if (size > 32)
  {
    seeds = data + (size - 32);
    nseeds = 32;
  }

  run_single_lookup_closures (face, seeds, nseeds);

  // Also exercise the subset path once to keep the container realistic and let
  // mutations reach the same GSUB through a second route, but do NOT replicate
  // the accepted harness's exact option/seed shape.
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      // Keep layout tables (do not drop GSUB/GPOS/GDEF) so closure runs.
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      // Seed the unicode set from the carved bytes so glyph-closure explores.
      for (size_t i = 0; i + 1 < nseeds; i += 2)
      {
        hb_codepoint_t cp = (hb_codepoint_t) ((seeds[i] << 8) | seeds[i + 1]);
        hb_set_add (codepoints, cp & 0xFFFFu);
      }
      hb_set_add (codepoints, 'A');

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}