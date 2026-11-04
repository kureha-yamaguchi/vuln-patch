#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H2 harness: drive GSUB SingleSubst (lookup type 1) closure.
 *
 * Root cause (shared with the recorded ContextFormat3 crash): the closure
 * machinery iterates over a Coverage subtable (CoverageFormat2 RangeRecord
 * array / CoverageFormat1 glyphArray) with the array length trusted from the
 * font, and reads 2-byte first/last/glyph fields that can run off the end of
 * the sanitized blob.
 *
 * The PoC reached that read through ContextFormat3 -> recurse_lookups ->
 * intersected_coverage_glyphs.  THIS harness reaches the same unchecked
 * Coverage walk through a *different* caller: hb_subset ->
 * _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure,
 * which calls SubstLookup::closure() on every GSUB lookup, and for a
 * SingleSubst lookup that is OT::SingleSubst::closure() iterating (this+coverage).
 *
 * We keep the reference harness's bytes->API mapping exactly (the fuzz bytes
 * are the font blob, passed through hb_blob_create / hb_face_create / hb_subset),
 * so the recorded PoC is still a valid seed and mutations of it explore the
 * SingleSubst dialect.  We do NOT re-encode or splice a fixed font: instead we
 * exercise multiple subset configurations to maximise coverage of the GSUB
 * closure entry (drop_layout off, various flags), and we let the fuzzer's
 * mutations of the font bytes drive coverageCount / rangeCount / RangeRecord
 * entries into the out-of-bounds region.
 */

static void
trySubset (hb_face_t *face,
	   const hb_codepoint_t text[],
	   int text_length,
	   bool drop_hints,
	   bool drop_layout,
	   bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);
  hb_set_t *codepoints = hb_subset_input_unicode_set (input);

  if (!drop_layout)
  {
    /* Keep GSUB so the subset plan runs the GSUB closure, which walks every
     * SingleSubst coverage via hb_ot_layout_lookups_substitute_closure. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));
  }

  for (int i = 0; i < text_length; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);
  {
    hb_blob_t *blob = hb_face_reference_blob (result);
    unsigned int length;
    const char *bdata = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (bdata[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (blob);
  }
  hb_face_destroy (result);

  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes->API mapping as the reference harness: the whole input is the
   * font blob, verbatim, no length prefix, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* A glyph set that is likely to intersect the SingleSubst coverage's
   * first/last range so the closure actually dereferences the array entries. */
  hb_codepoint_t text[] =
  {
    0, 1, 2, 3, 4, 5, 6, 7,
    'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z',
    0x41, 0xFFFF, 0x100, 0x7F
  };
  const int text_len = (int) (sizeof (text) / sizeof (text[0]));

  /* Carve a couple of controlling bits from the fuzz bytes so mutations can
   * toggle the subset configuration without us re-encoding the font. */
  uint8_t cfg = size ? data[0] : 0;

  bool retain_gids = (cfg & 0x01) != 0;
  bool drop_hints  = (cfg & 0x02) != 0;

  /* Primary route: keep layout (drop_layout=false) so GSUB closure runs and
   * SingleSubst::closure walks (this+coverage). This is the H2 path. */
  trySubset (face, text, text_len, drop_hints, /*drop_layout=*/false, retain_gids);

  /* Secondary pass: also drive it with a data-derived codepoint set, which can
   * push the intersection set to select different RangeRecord/glyphArray
   * entries during the closure walk. */
  if (size >= sizeof (hb_codepoint_t) * 8)
  {
    hb_codepoint_t text_from_data[16];
    memset (text_from_data, 0, sizeof (text_from_data));
    size_t copy = sizeof (text_from_data);
    if (copy > size) copy = size & ~((size_t) 3);
    if (copy)
      memcpy (text_from_data, data + size - copy, copy);
    unsigned text_size = (unsigned) (copy / sizeof (hb_codepoint_t));
    if (text_size)
      trySubset (face, text_from_data, (int) text_size,
		 drop_hints, /*drop_layout=*/false, !retain_gids);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}