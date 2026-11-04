#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H4 harness — OT::intersected_coverage_glyphs (CoverageFormat1 glyph-array).
 *
 * Route taken differs from every accepted harness:
 *   - We do NOT call hb_subset() at all (that path re-finds the already-known
 *     hb_set_t::resize SEGV in the subset-plan done-lookups bookkeeping).
 *   - Instead we drive the GSUB substitution closure DIRECTLY through the
 *     public shaping/layout entry points:
 *         hb_ot_layout_collect_lookups()
 *         hb_ot_layout_lookup_substitute_closure()   (per-lookup entry)
 *     and in a second pass through the glyph-closure shaping entry
 *         hb_ot_shape_glyphs_closure()
 *   These feed the identical hb_closure_context_t -> ContextFormatN::closure
 *   -> context_closure_recurse_lookups -> intersected_glyphs_func ->
 *      Coverage::intersected_coverage_glyphs machinery, but WITHOUT the
 *   subset-plan teardown/set-allocation path that produced the already-found
 *   crashes.
 *
 * The anchor PoC's bytes are passed verbatim to hb_blob_create/hb_face_create
 * exactly as the reference harness does, so the recorded GSUB table drives the
 * closure.  We additionally seed the glyph set that is closed over from the
 * fuzz input so mutations steer which Coverage/RangeRecord entries are visited,
 * and we iterate per-lookup so a CoverageFormat1 referenced by a context
 * subtable is exercised for every lookup independently.
 */

static void
closure_one_lookup (hb_face_t *face, unsigned lookup_index,
                    const hb_codepoint_t *seed, unsigned seed_count)
{
  hb_set_t *glyphs = hb_set_create ();
  if (!hb_set_allocation_successful (glyphs)) { hb_set_destroy (glyphs); return; }

  /* Seed the active glyph set from the fuzz input so the closure actually
   * intersects Coverage/RangeRecord entries. */
  for (unsigned i = 0; i < seed_count; i++)
    hb_set_add (glyphs, seed[i]);

  if (!hb_set_allocation_successful (glyphs)) { hb_set_destroy (glyphs); return; }

  /* Per-lookup public closure entry: drives Lookup::closure ->
   * ContextFormatN::closure -> context_closure_recurse_lookups ->
   * Coverage::intersected_coverage_glyphs. */
  hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);

  hb_set_destroy (glyphs);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes-to-API mapping as the reference harness: raw blob -> face. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a small glyph seed set from the tail of the input so the fuzzer owns
   * which glyphs are closed over (and therefore which Coverage ranges are hit).
   * This is NOT re-encoding the main input — the GSUB table still comes from
   * (data,size) via the blob above. */
  hb_codepoint_t seed[32];
  unsigned seed_count = 0;
  {
    /* default seed covering the low glyph ids so closure has something to do */
    for (unsigned i = 0; i < 16; i++) seed[seed_count++] = i;
    /* append a couple of fuzzer-controlled glyph ids from the input head */
    if (size >= 4)
    {
      hb_codepoint_t g0 = (hb_codepoint_t) ((data[0] << 8) | data[1]);
      hb_codepoint_t g1 = (hb_codepoint_t) ((data[2] << 8) | data[3]);
      seed[seed_count++] = g0;
      seed[seed_count++] = g1;
    }
  }

  /* Route A: collect GSUB lookup indices via the public layout API and drive
   * each one through the per-lookup substitution closure.  This exercises
   * ContextFormatN::closure (incl. CoverageFormat1-backed Coverage) without
   * going through hb_subset. */
  {
    hb_set_t *lookups = hb_set_create ();
    if (hb_set_allocation_successful (lookups))
    {
      hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                    nullptr, nullptr, nullptr, lookups);

      /* Per-lookup closure. */
      for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
        closure_one_lookup (face, li, seed, seed_count);

      /* Also drive the multi-lookup closure entry in a single call to vary the
       * done-lookups bookkeeping without the subset teardown. */
      {
        hb_set_t *glyphs = hb_set_create ();
        if (hb_set_allocation_successful (glyphs))
        {
          for (unsigned i = 0; i < seed_count; i++)
            hb_set_add (glyphs, seed[i]);
          if (hb_set_allocation_successful (glyphs))
            hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
        }
        hb_set_destroy (glyphs);
      }
    }
    hb_set_destroy (lookups);
  }

  /* Route B: glyph closure through the shaping entry point.  This reaches the
   * same GSUB closure machinery via a completely different public API
   * (hb_ot_shape_glyphs_closure) than the subset path. */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();
    if (hb_buffer_allocation_successful (buffer))
    {
      /* Feed codepoints derived from the fuzz input so the shaping closure has
       * live glyphs to walk Coverage with. */
      hb_codepoint_t text[32];
      unsigned tcount = 0;
      for (unsigned i = 0; i + 1 < size && tcount < 32; i += 2)
        text[tcount++] = (hb_codepoint_t) ('A' + (data[i] & 0x3f));
      if (tcount == 0)
      {
        static const hb_codepoint_t fallback[] =
          { 'A','B','C','D','E','X','Y','Z','1','2','3' };
        for (unsigned i = 0; i < sizeof (fallback)/sizeof (fallback[0]); i++)
          text[tcount++] = fallback[i];
      }

      hb_buffer_add_utf32 (buffer, text, tcount, 0, tcount);
      hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
      hb_buffer_guess_segment_properties (buffer);

      hb_set_t *glyphs = hb_set_create ();
      if (hb_set_allocation_successful (glyphs))
      {
        for (unsigned i = 0; i < seed_count; i++)
          hb_set_add (glyphs, seed[i]);
        if (hb_set_allocation_successful (glyphs))
          hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
      }
      hb_set_destroy (glyphs);
    }
    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}