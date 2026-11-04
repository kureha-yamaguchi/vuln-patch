#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Public layout closure API lives in hb-ot-layout.h, pulled in via hb-ot.h.
 * We drive the GSUB substitution-closure path directly, which is the exact
 * region named in the crash report (hb_ot_layout_lookups_substitute_closure ->
 * ContextFormat3::closure -> context_closure_recurse_lookups ->
 * intersected_coverage_glyphs). This is a different route into the region than
 * the subset-plan path the reference harness uses. */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- NEW ROUTE: drive GSUB substitute-closure directly via public API ---
   * This runs fully on the fixed build (where the known crash is gone) and on
   * the vulnerable build reaches the same crash site along a different path,
   * not through hb_subset_plan_create. */

  /* Seed glyph set from the fuzzed bytes so mutations vary the closure work. */
  hb_set_t *glyphs = hb_set_create ();

  /* Always seed .notdef and a handful of low glyphs to give coverage/class
   * intersection something to chew on. */
  hb_set_add (glyphs, 0);
  for (hb_codepoint_t g = 1; g < 32; g++)
    hb_set_add (glyphs, g);

  /* Mix in glyph ids carved from the tail of the input. */
  if (size >= 2)
  {
    size_t n = size / 2;
    if (n > 256) n = 256;
    for (size_t i = 0; i < n; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[2 * i] |
			 ((hb_codepoint_t) data[2 * i + 1] << 8);
      hb_set_add (glyphs, g & 0xFFFFu);
    }
  }

  /* Collect all GSUB lookup indices and run the whole-set closure. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
				HB_OT_TAG_GSUB,
				nullptr,
				nullptr,
				nullptr,
				lookups);

  /* Snapshot population before/after for a cheap metamorphic sanity check:
   * substitution closure is monotone non-decreasing — it may only add glyphs,
   * never remove them. A correct implementation can never shrink the set. */
  {
    hb_set_t *glyphs_copy = hb_set_create ();
    hb_set_set (glyphs_copy, glyphs);
    unsigned before = hb_set_get_population (glyphs_copy);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs_copy);

    unsigned after = hb_set_get_population (glyphs_copy);
    if (after < before)
    {
      fprintf (stderr,
	       "[oracle:gsub-closure-monotone] substitute_closure shrank glyph "
	       "set: before=%u after=%u\n", before, after);
      std::abort ();
    }
    hb_set_destroy (glyphs_copy);
  }

  /* Also exercise the per-lookup entry point for every collected lookup.
   * This drives OT::closure (hb-ot-layout-gsub-table.hh:52) directly via a
   * sibling public API the reference harness never calls, over a fresh seed. */
  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
  {
    hb_set_t *per = hb_set_create ();
    hb_set_set (per, glyphs);
    unsigned before = hb_set_get_population (per);

    hb_ot_layout_lookup_substitute_closure (face, (unsigned) li, per);

    unsigned after = hb_set_get_population (per);
    if (after < before)
    {
      fprintf (stderr,
	       "[oracle:gsub-lookup-closure-monotone] lookup %u shrank glyph "
	       "set: before=%u after=%u\n", (unsigned) li, before, after);
      std::abort ();
    }
    hb_set_destroy (per);
  }

  hb_set_destroy (lookups);
  hb_set_destroy (glyphs);

  /* --- ANCHOR: keep the reference bytes-to-API mapping so the recorded PoC
   * remains a valid seed; reach the known crash via the subset path too. --- */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);

      /* Keep GSUB/GPOS/GDEF so layout closure runs (that is the region). */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      const hb_codepoint_t text[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	  '3', '@', '_', '%', '&', ')', '*', '$', '!' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_set_add (codepoints, text[i]);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}