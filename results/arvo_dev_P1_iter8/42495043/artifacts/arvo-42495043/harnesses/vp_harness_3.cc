#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Keep the reference harness's bytes-to-API mapping intact: the whole
   * (data,size) buffer is the font blob, no re-encoding, no length prefix.
   * The recorded PoC is a GSUB-bearing font; the fuzzer owns the Coverage
   * table's coverageFormat / rangeCount / RangeRecord bytes inside it. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);

  /* Carve a face index from the tail so mutation can exercise alternate
   * faces in a collection without disturbing the main font bytes. */
  unsigned int face_index = 0;
  if (size >= 1)
    face_index = data[size - 1] & 0x0F;

  hb_face_t *face = hb_face_create (blob, face_index);

  /* ---- NEW ROUTE into the region (not in the accepted-call list) ----
   * Drive the sanitized GSUB layout tables through the public layout-query
   * APIs BEFORE the subset anchor.  These parse the same GSUB/Coverage
   * structures the closure code will walk, so on the fixed build the fuzzer
   * has a second, independent door into the layout parsing region.  These
   * are safe to call on any face (they operate on sanitized accelerators). */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_set_t *features = hb_set_create ();

    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);
    hb_ot_layout_collect_features (face, HB_OT_TAG_GSUB,
				   nullptr, nullptr, nullptr, features);

    /* Also touch the GPOS/GDEF sibling tables via the same query API to
     * widen coverage of the Coverage/RangeRecord parsing idioms. */
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GPOS,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_destroy (features);
    hb_set_destroy (lookups);
  }

  /* Quick public API touch, as the reference harness does. */
  {
    hb_set_t *output = hb_set_create ();
    hb_face_collect_unicodes (face, output);
    hb_set_destroy (output);
  }

  /* ---- ANCHOR: drive the GSUB closure through the sanitized subset plan ----
   * hb_subset() -> hb_subset_plan_create() -> _populate_gids_to_retain()
   * -> _gsub_closure_glyphs_lookups_features()
   * -> hb_ot_layout_lookups_substitute_closure()
   * -> GSUB lookup closures -> ContextFormat*::closure()
   * -> context_closure_recurse_lookups() -> intersected_coverage_glyphs()
   * -> CoverageFormat2::intersected_coverage_glyphs() -> RangeRecord::intersects().
   *
   * This is the correct, library-owned way to reach the H3 site: the closure
   * context is created and initialised inside hb_subset_plan_create, so we do
   * NOT misuse the raw closure API.  The fuzzer owns the Coverage table bytes,
   * letting rangeCount exceed the table/blob extent to drive the OOB read. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      /* Carve subset flags from the fuzz input so mutations cover the
       * drop_hints / retain_gids option paths explicitly. */
      uint8_t flags = size >= 2 ? data[size - 2] : 0;
      bool drop_hints  = flags & (1u << 0);
      bool retain_gids = flags & (1u << 2);

      hb_subset_input_set_drop_hints (input, drop_hints);
      hb_subset_input_set_retain_gids (input, retain_gids);

      /* Keep GSUB/GPOS/GDEF so the closure actually walks the layout
       * subtables (this is what makes the H3 Coverage path reachable). */
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
		  HB_TAG ('G', 'D', 'E', 'F'));

      /* Request a spread of codepoints so cmap closure produces a non-empty
       * glyph set, giving the GSUB closure non-trivial active glyphs to
       * intersect against the (possibly under-bounded) Coverage ranges. */
      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      static const hb_codepoint_t text[] =
	{ 'A','B','C','D','E','X','Y','Z','1','2','3',
	  '@','_','%','&',')','*','$','!' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_set_add (codepoints, text[i]);

      /* Also fold in codepoints carved from the fuzz tail so mutation can
       * select glyphs that specifically land inside the mutated ranges. */
      if (size >= 8)
      {
	for (unsigned i = 0; i < 4; i++)
	{
	  hb_codepoint_t cp =
	    (hb_codepoint_t) data[size - 8 + i * 2] |
	    ((hb_codepoint_t) data[size - 8 + i * 2 + 1] << 8);
	  hb_set_add (codepoints, cp);
	}
      }

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}