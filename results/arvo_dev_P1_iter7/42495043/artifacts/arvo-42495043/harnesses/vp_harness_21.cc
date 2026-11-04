#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H6: GPOS ContextFormat3 / ChainContextFormat3 closure over malformed Coverage.
 *
 * Root cause (same as the GSUB PoC): RangeRecord::intersects and the
 * CoverageFormat2 / CoverageFormat1 walkers trust rangeCount / glyphArray.len
 * taken from the font and perform 2-byte reads of first/last/glyph that run
 * off the sanitized blob when a Context/ChainContext format-3 lookup recurses
 * into a truncated Coverage subtable.
 *
 * The GSUB route goes through _gsub_closure_glyphs_lookups_features ->
 * hb_ot_layout_lookups_substitute_closure.  The GPOS route goes through
 * _gpos_closure_lookups_features, a SEPARATE closure driver reached from
 * hb_subset / _populate_gids_to_retain when close_over_gpos is enabled
 * (GPOS not in drop_tables).  Both end up in the same Context closure
 * machinery and the same Coverage intersects helper -- but through a
 * different public-API-adjacent entry.
 *
 * To force the GPOS path (and avoid merely re-finding the GSUB crash), we
 * DROP GSUB but KEEP GPOS/GDEF, so close_over_gsub is false and
 * close_over_gpos is true.
 *
 * The fuzzer owns the whole font blob: the recorded PoC (seeded first)
 * contains a GSUB table; its bytes-to-API mapping is the raw (data,size)
 * blob passed to hb_face_create, exactly like the reference harness, so the
 * seed remains valid.  Mutation can grow a GPOS table / mutate its Coverage.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 1) return 0;

  /* Same bytes-to-API mapping as the reference harness: the whole input is
   * the font blob, no length prefix, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a small control byte from the fuzz input (last byte) for options,
   * giving libFuzzer the full range of the controlling bits. */
  uint8_t ctrl = data[size - 1];
  bool drop_hints  = ctrl & (1 << 0);
  bool retain_gids = ctrl & (1 << 1);
  bool keep_gdef   = ctrl & (1 << 2);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    hb_subset_input_set_drop_hints (input, drop_hints);
    hb_subset_input_set_retain_gids (input, retain_gids);

    hb_set_t *drop = hb_subset_input_drop_tables_set (input);

    /* NEW ROUTE: keep GPOS out of drop_tables so close_over_gpos is enabled,
     * driving _gpos_closure_lookups_features over the font's GPOS lookups.
     * Deliberately DROP GSUB so we are not taking the GSUB closure path that
     * the original PoC and earlier harnesses exercise. */
    hb_set_add (drop, HB_TAG ('G', 'S', 'U', 'B'));   /* drop GSUB */
    hb_set_del (drop, HB_TAG ('G', 'P', 'O', 'S'));   /* keep GPOS -> close_over_gpos */
    if (keep_gdef)
      hb_set_del (drop, HB_TAG ('G', 'D', 'E', 'F')); /* keep GDEF too, sometimes */
    else
      hb_set_add (drop, HB_TAG ('G', 'D', 'E', 'F'));

    /* Give the closure some glyphs/unicodes to iterate over so the GPOS
     * lookup closure actually walks Coverage tables with a non-empty set. */
    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
      hb_set_add (codepoints, cp);
    /* A couple of explicit glyph ids too, carved from the input. */
    hb_set_t *glyphs = hb_subset_input_glyph_set (input);
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, (hb_codepoint_t) data[0]);
    if (size >= 2)
      hb_set_add (glyphs, (hb_codepoint_t) ((data[0] << 8) | data[1]));

    /* Anchored call: reaches _populate_gids_to_retain ->
     * _gpos_closure_lookups_features -> Context closure -> Coverage intersects. */
    hb_face_t *result = hb_subset (face, input);

    /* Access the produced blob a little, like the reference harness, so the
     * result is really materialised on the fixed build. */
    if (result)
    {
      hb_blob_t *rblob = hb_face_reference_blob (result);
      unsigned int length = 0;
      const char *rdata = hb_blob_get_data (rblob, &length);
      unsigned int bytes_count = 0;
      for (unsigned int i = 0; i < length; ++i)
	if (rdata[i]) ++bytes_count;
      (void) bytes_count;
      hb_blob_destroy (rblob);
      hb_face_destroy (result);
    }

    hb_subset_input_destroy (input);
  }

  /* Second pass: also drive the GPOS closure with GDEF+GPOS kept and GSUB
   * kept too, so the subset additionally runs the full layout closure set --
   * a different option combination reaching the same region through a
   * different drop_tables configuration (lets mutations explore both). */
  hb_subset_input_t *input2 = hb_subset_input_create_or_fail ();
  if (input2)
  {
    hb_set_t *drop = hb_subset_input_drop_tables_set (input2);
    hb_set_del (drop, HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (drop, HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (drop, HB_TAG ('G', 'D', 'E', 'F'));

    hb_set_t *codepoints = hb_subset_input_unicode_set (input2);
    hb_set_add (codepoints, (hb_codepoint_t) data[0]);
    hb_set_add (codepoints, 'A');

    hb_face_t *result2 = hb_subset (face, input2);
    if (result2)
      hb_face_destroy (result2);
    hb_subset_input_destroy (input2);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}