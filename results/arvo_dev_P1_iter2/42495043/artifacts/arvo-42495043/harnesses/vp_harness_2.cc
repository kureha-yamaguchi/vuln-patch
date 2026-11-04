#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"
#include "hb.h"

/* hb_ot_shape_glyphs_closure is a public-ish OT API; declare it in case the
 * bundled hb-ot.h in this build doesn't expose it. It is defined in
 * src/hb-ot-shape.cc with C linkage and reaches
 * hb_ot_layout_lookups_substitute_closure -> OT::closure -> the crash region. */
extern "C" void
hb_ot_shape_glyphs_closure (hb_font_t *font,
			    hb_buffer_t *buffer,
			    const hb_feature_t *features,
			    unsigned int num_features,
			    hb_set_t *glyphs);

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes-to-API mapping as the reference harness: the raw font bytes
   * become a blob/face directly (no re-encoding, no length prefix). */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Route 1 (NEW): drive the GSUB closure through the shaping path. ----
   * hb_ot_shape_glyphs_closure() -> hb_ot_layout_lookups_substitute_closure()
   * -> SubstLookup::closure dispatch -> ContextFormat3::closure ->
   * context_closure_lookup -> context_closure_recurse_lookups ->
   * Coverage::intersected_coverage_glyphs -> RangeRecord::intersects ->
   * BEInt<...>::operator unsigned short  (the anchored crash site).
   *
   * This takes the *font*/*buffer* entry point that no accepted harness uses,
   * so on the fixed build the harness continues past here and the fuzzer gets
   * to explore shaping-driven closure. */
  hb_font_t *font = hb_font_create (face);
  if (font)
  {
    hb_buffer_t *buffer = hb_buffer_create ();
    if (buffer)
    {
      /* Seed the buffer with codepoints carved from the input so mutation
       * can steer which glyphs participate in the closure. */
      unsigned int added = 0;
      for (size_t i = 0; i + 1 < size && added < 64; i += 2, ++added)
      {
	hb_codepoint_t cp = (hb_codepoint_t) data[i] |
			    ((hb_codepoint_t) data[i + 1] << 8);
	if (cp == 0) cp = 'A' + (added & 31);
	hb_buffer_add (buffer, cp, added);
      }
      /* Always have at least some content. */
      if (added == 0)
      {
	static const hb_codepoint_t seed[] =
	  { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
	for (unsigned int i = 0; i < sizeof (seed) / sizeof (seed[0]); ++i)
	  hb_buffer_add (buffer, seed[i], i);
      }

      hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
      hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
      hb_buffer_guess_segment_properties (buffer);

      hb_set_t *glyphs = hb_set_create ();
      if (glyphs)
      {
	/* This is the anchored call that reaches the crash region via a
	 * different public entry point than any accepted harness. */
	hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);

	/* Also exercise the single-lookup closure entry point over the
	 * collected glyph set, another uncovered public route into
	 * OT::closure for GSUB lookups. */
	hb_set_t *lookups = hb_set_create ();
	if (lookups)
	{
	  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
					nullptr, nullptr, nullptr, lookups);
	  for (hb_codepoint_t li = HB_SET_VALUE_INVALID;
	       hb_set_next (lookups, &li); )
	    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
	  hb_set_destroy (lookups);
	}

	hb_set_destroy (glyphs);
      }

      hb_buffer_destroy (buffer);
    }
    hb_font_destroy (font);
  }

  /* ---- Route 2: keep the subset anchor so the recorded PoC remains a valid
   * seed (hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain ->
   * _gsub_closure_glyphs_lookups_features -> same closure region). ---- */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* flags carved from the tail of the input, like the reference harness. */
    uint8_t flags = size ? data[size - 1] : 0;
    hb_subset_input_set_drop_hints (input, flags & (1 << 0));
    hb_subset_input_set_retain_gids (input, flags & (1 << 2));

    /* Do NOT drop layout tables -> keep GSUB/GPOS/GDEF so the closure runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input),
		HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input),
		HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input),
		HB_TAG ('G', 'D', 'E', 'F'));

    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    /* Pull unicode codepoints from the input so mutation varies the set. */
    unsigned int added = 0;
    for (size_t i = 0; i + 1 < size && added < 32; i += 2, ++added)
    {
      hb_codepoint_t cp = (hb_codepoint_t) data[i] |
			  ((hb_codepoint_t) data[i + 1] << 8);
      hb_set_add (codepoints, cp);
    }
    static const hb_codepoint_t seed[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z' };
    for (unsigned int i = 0; i < sizeof (seed) / sizeof (seed[0]); ++i)
      hb_set_add (codepoints, seed[i]);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}