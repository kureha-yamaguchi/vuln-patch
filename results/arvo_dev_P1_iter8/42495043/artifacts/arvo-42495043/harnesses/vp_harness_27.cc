#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* Declared in src/hb-ot-shape.h (public-ish ot API); reachable in this build. */
extern "C" void
hb_ot_shape_glyphs_closure (hb_font_t *font,
			    hb_buffer_t *buffer,
			    const hb_feature_t *features,
			    unsigned int num_features,
			    hb_set_t *glyphs);

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Keep the reference harness's bytes-to-API mapping for the main input:
     the whole (data,size) IS the font file, exactly as the PoC was shaped. */
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: drive GSUB closure through SHAPING, not subsetting. ----
   * hb_ot_shape_glyphs_closure() calls hb_ot_layout_lookups_substitute_closure()
   * over the same GSUB subtables, reaching CoverageFormat2::intersected_coverage_glyphs
   * via context_closure_recurse_lookups -> intersected_coverage_glyphs, the H3 site.
   * This entry point is not exercised by any accepted harness.
   */
  hb_font_t *font = hb_font_create (face);

  {
    hb_buffer_t *buffer = hb_buffer_create ();

    /* Seed the buffer with codepoints carved from the fuzz tail so the
     * closure has a non-empty active glyph set to intersect against the
     * Coverage/RangeRecord arrays. Let the fuzzer own these values. */
    unsigned n = 0;
    hb_codepoint_t cps[16];
    unsigned avail = size / 2;
    if (avail > 16) avail = 16;
    for (unsigned i = 0; i < avail; i++)
    {
      /* 16-bit BE-ish carve from the data head; full range, not clamped. */
      hb_codepoint_t cp = (hb_codepoint_t) data[i * 2] << 8 | data[i * 2 + 1];
      cps[n++] = cp ? cp : (hb_codepoint_t) ('A' + i);
    }
    if (n == 0)
      cps[n++] = 'A';

    for (unsigned i = 0; i < n; i++)
      hb_buffer_add (buffer, cps[i], i);

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    hb_set_t *glyphs = hb_set_create ();

    /* This drives hb_ot_layout_lookups_substitute_closure over the real GSUB
     * parsed from the fuzzed font, hitting the H3 Coverage closure path. */
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);

    hb_set_destroy (glyphs);
    hb_buffer_destroy (buffer);
  }

  /* ---- Also exercise the per-lookup substitute-closure entry directly. ----
   * hb_ot_layout_lookup_substitute_closure() -> OT::closure / recurse chain,
   * another route into the same region driven by fuzzer-selected lookup indices. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *out = hb_set_create ();
    /* Seed a glyph into the OUT set so closure has something to propagate. */
    hb_set_add (out, 1);

    /* Pick a lookup index from the fuzz bytes (full range, unvalidated). */
    unsigned pick = 0;
    if (size >= 2)
      pick = ((unsigned) data[size - 1] << 8 | data[size - 2]);

    /* Run over the collected lookups via the whole-set closure API ... */
    hb_ot_layout_lookups_substitute_closure (face, lookups, out);

    /* ... and over the fuzzer-chosen single lookup index via the per-lookup API,
     * a route no accepted harness takes. */
    hb_ot_layout_lookup_substitute_closure (face, pick, out);

    hb_set_destroy (out);
    hb_set_destroy (lookups);
  }

  /* ---- ANCHOR: reproduce the original subset-driven path last, so on the
   * FIXED build (where the crash is gone) the new routes above still run,
   * and on the VULNERABLE build the seed PoC still triggers via subsetting. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);

      /* Keep GSUB/GPOS/GDEF so layout closure runs during subsetting. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      static const hb_codepoint_t text[] =
	{ 'A','B','C','D','E','X','Y','Z','1','2','3','@','_','%','&',')','*','$','!' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_set_add (codepoints, text[i]);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}