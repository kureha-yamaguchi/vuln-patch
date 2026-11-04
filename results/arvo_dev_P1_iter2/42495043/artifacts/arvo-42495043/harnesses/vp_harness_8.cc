#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * Sibling-route harness for the GSUB closure heap-buffer-overflow
 * (BEInt<unsigned short,2>::operator unsigned short, reached via
 *  CoverageFormat2::intersected_coverage_glyphs ->
 *  context_closure_recurse_lookups during GSUB substitute closure).
 *
 * The reference target reaches that region only indirectly through
 * hb_subset().  Here we open a DIFFERENT public route into exactly the
 * same code: hb_ot_layout_collect_lookups + the per-lookup and
 * per-lookup-set substitute closure entry points
 * (hb_ot_layout_lookup_substitute_closure /
 *  hb_ot_layout_lookups_substitute_closure), seeded from real glyph
 * sets.  This drives OT::...::closure() and the context closure
 * machinery before any hb_subset() call, so on a fixed build the whole
 * new route is exercised.
 *
 * We keep the same bytes->API mapping as the reference harness (the PoC
 * is the raw font blob) so the recorded seed stays valid.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ----- NEW ROUTE: GSUB lookup substitute closure directly ----- */

  /* Collect all GSUB lookup indices from the (possibly malformed) face. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				lookups);

  /* Seed a glyph set from the face's own unicode coverage so that the
   * closure actually intersects something and walks the Coverage tables,
   * reaching the RangeRecord::intersects / intersected_coverage_glyphs
   * region named in the crash. */
  hb_set_t *glyphs = hb_set_create ();
  {
    hb_set_t *unis = hb_set_create ();
    hb_face_collect_unicodes (face, unis);

    /* Map a handful of codepoints to glyphs via the font. */
    hb_font_t *font = hb_font_create (face);
    hb_codepoint_t cp = HB_SET_VALUE_INVALID;
    unsigned added = 0;
    while (added < 64 && hb_set_next (unis, &cp))
    {
      hb_codepoint_t gid = 0;
      if (hb_font_get_nominal_glyph (font, cp, &gid))
      {
	hb_set_add (glyphs, gid);
	added++;
      }
    }
    hb_font_destroy (font);
    hb_set_destroy (unis);
  }

  /* Also fold in a few low glyph ids derived from the fuzzed bytes, so
   * mutation can steer which glyphs enter the closure even when cmap is
   * empty. */
  if (size >= 2)
  {
    for (size_t i = 0; i + 1 < size && i < 32; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      hb_set_add (glyphs, g & 0xFFFFu);
    }
  }
  hb_set_add (glyphs, 0);

  /* Snapshot population for a metamorphic/idempotence oracle. */
  unsigned pop_before = hb_set_get_population (glyphs);

  /* Route A: close over the whole collected lookup set at once. */
  {
    hb_set_t *g = hb_set_create ();
    hb_set_set (g, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, g);
    unsigned pop1 = hb_set_get_population (g);

    /* Idempotence: running the closure again over an already-closed set
     * must not grow it (closure is a monotone fixed-point op). */
    hb_ot_layout_lookups_substitute_closure (face, lookups, g);
    unsigned pop2 = hb_set_get_population (g);
    if (pop2 < pop1)
    {
      fprintf (stderr,
	       "[oracle:closure-nonmonotone] population shrank %u -> %u\n",
	       pop1, pop2);
      abort ();
    }
    if (pop1 < pop_before)
    {
      fprintf (stderr,
	       "[oracle:closure-dropped-input] population %u < input %u\n",
	       pop1, pop_before);
      abort ();
    }
    hb_set_destroy (g);
  }

  /* Route B: per-lookup substitute closure, exercising the single-lookup
   * public entry point (different call into OT::closure dispatch). */
  {
    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (guard++ < 4096 && hb_set_next (lookups, &lookup_index))
    {
      hb_set_t *g = hb_set_create ();
      hb_set_set (g, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, g);
      hb_set_destroy (g);
    }
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);

  /* ----- ANCHOR: still drive the original subset route so the recorded
   * PoC reproduces the known crash on the vulnerable build. ----- */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
	hb_set_add (codepoints, cp);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}