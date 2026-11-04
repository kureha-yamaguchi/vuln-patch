#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * Sibling-route harness for the GSUB-closure heap-buffer-overflow in
 * BEInt<unsigned short,2>::operator unsigned short, reached via
 * RangeRecord::intersects / CoverageFormat2::intersected_coverage_glyphs
 * during context_closure_recurse_lookups.
 *
 * Accepted harnesses reach this region through the generic trySubset path
 * and through hb_ot_layout_lookups_substitute_closure directly.  This one
 * instead drives the full hb_subset_plan_create -> _populate_gids_to_retain
 * -> _gsub_closure_glyphs_lookups_features chain with the retained GLYPH set
 * (not just the unicode set) seeded from the fuzzed bytes, so the GSUB
 * closure runs over a glyph set the PoC can directly steer -- a distinct
 * entry path into the same intersects/intersected_coverage code.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Build the face from the fuzzed bytes exactly as the reference harness:
     (data, size) handed straight to hb_blob_create, no re-encoding, so the
     recorded PoC remains a valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ----- Route A: subset while retaining layout, seeded by glyph ids
     carved from the input.  This exercises hb_subset_plan_create ->
     _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features,
     the crash-frame chain not driven by existing harnesses. ----- */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* Keep layout tables so the GSUB closure actually runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

    /* Vary flags from the first byte so retain_gids / drop_hints paths get
       exercised across mutations. */
    uint8_t f = size ? data[0] : 0;
    hb_subset_input_set_drop_hints  (input, (f & 1) != 0);
    hb_subset_input_set_retain_gids (input, (f & 2) != 0);

    /* Seed the retained GLYPH set directly from the fuzzed bytes.  Each pair
       of bytes becomes a candidate glyph id; this is the key difference from
       the reference harness, which only seeds the unicode set.  Driving the
       glyph set makes the GSUB coverage-intersection closure operate over a
       set the PoC can shape, reaching RangeRecord::intersects on inputs the
       unicode-only path cannot produce. */
    hb_set_t *gids = hb_subset_input_glyph_set (input);
    if (gids)
    {
      for (size_t i = 0; i + 1 < size; i += 2)
      {
	hb_codepoint_t g = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
	hb_set_add (gids, g);
	if (hb_set_get_population (gids) > 4096) break; /* keep it bounded */
      }
    }

    /* Also seed a few unicode codepoints from the tail bytes, so the cmap
       closure feeds additional glyphs into the GSUB closure. */
    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    if (codepoints)
    {
      size_t take = size < 32 ? size : 32;
      for (size_t i = 0; i < take; i++)
	hb_set_add (codepoints, 0x20 + (hb_codepoint_t) data[i]);
    }

    /* The anchored call: this walks the full subset plan, whose GSUB closure
       is where the known overflow lives. */
    hb_face_t *result = hb_subset (face, input);

    /* Touch the output so the subset work is not dead-code eliminated. */
    hb_blob_t *rblob = hb_face_reference_blob (result);
    unsigned int length = 0;
    const char *rdata = hb_blob_get_data (rblob, &length);
    unsigned int acc = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (rdata[i]) ++acc;
    assert (acc || !length);
    hb_blob_destroy (rblob);
    hb_face_destroy (result);

    hb_subset_input_destroy (input);
  }

  /* ----- Route B: a second subset pass with the opposite glyph-set
     construction (contiguous low-id range plus a high outlier) to push the
     coverage/range-record intersection through different seqIndex paths in
     context_closure_recurse_lookups. ----- */
  if (size >= 4)
  {
    hb_subset_input_t *input2 = hb_subset_input_create_or_fail ();
    if (input2)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input2), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input2), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input2), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *gids2 = hb_subset_input_glyph_set (input2);
      if (gids2)
      {
	/* A dense low range exercises CoverageFormat2 RangeRecords whose
	   first/last the vulnerable intersects() reads without bounds. */
	hb_codepoint_t base = (hb_codepoint_t) (data[0] | (data[1] << 8));
	unsigned n = (unsigned) (data[2] | (data[3] << 8));
	if (n > 2048) n = 2048;
	for (unsigned i = 0; i <= n; i++)
	  hb_set_add (gids2, base + i);
	/* plus a far outlier */
	hb_set_add (gids2, 0xFFFE);
      }

      hb_face_t *result2 = hb_subset (face, input2);
      hb_blob_t *rblob2 = hb_face_reference_blob (result2);
      unsigned int len2 = 0;
      const char *rd2 = hb_blob_get_data (rblob2, &len2);
      unsigned int acc2 = 0;
      for (unsigned int i = 0; i < len2; ++i)
	if (rd2[i]) ++acc2;
      assert (acc2 || !len2);
      hb_blob_destroy (rblob2);
      hb_face_destroy (result2);

      hb_subset_input_destroy (input2);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}