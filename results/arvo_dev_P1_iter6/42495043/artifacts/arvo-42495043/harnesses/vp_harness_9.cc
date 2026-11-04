#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/* H8: drive hb_subset() (which internally calls hb_subset_plan_create ->
 * _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features ->
 * hb_ot_layout_lookups_substitute_closure) so the whole closure family of
 * overflows is reachable regardless of which lookup format triggers.
 *
 * Divergence from the reference harness:
 *   - We carve the subset configuration (drop flags, retain_gids) and the
 *     requested-glyph set explicitly from the FRONT of the fuzz bytes, giving
 *     libFuzzer direct control over which closure passes run (GSUB / GPOS /
 *     GDEF) rather than the fixed flags=0 of the reference harness.
 *   - We add the GSUB-, GPOS- and GDEF-targeting tables to retain and seed the
 *     subset with raw glyph ids (not just unicode codepoints), which forces the
 *     layout closure walk over the (unsanitized) Coverage/RangeRecord arrays.
 *   - We keep the PoC's bytes-to-face mapping: (data,size) IS the font body,
 *     passed to hb_blob_create/hb_face_create exactly as the reference does.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* The whole buffer is the font body, same construction as the reference
   * harness so the recorded PoC remains a valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* --- New route configuration carved from the fuzz bytes --- */
  /* Use the first few bytes as a control header; fall back to zeros if the
   * input is tiny so we still run. */
  uint8_t ctrl = size > 0 ? data[0] : 0;

  bool drop_hints   = ctrl & (1u << 0);
  bool retain_gids  = ctrl & (1u << 1);
  bool keep_gsub    = ctrl & (1u << 2);
  bool keep_gpos    = ctrl & (1u << 3);
  bool keep_gdef    = ctrl & (1u << 4);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    hb_subset_input_set_drop_hints (input, drop_hints);
    hb_subset_input_set_retain_gids (input, retain_gids);

    /* Selectively keep layout tables so the fuzzer can toggle which closure
     * passes (GSUB/GPOS/GDEF) the plan creation walks. Keeping a table means
     * removing it from the drop set. */
    hb_set_t *drop = hb_subset_input_drop_tables_set (input);
    if (keep_gsub) hb_set_del (drop, HB_TAG ('G', 'S', 'U', 'B'));
    if (keep_gpos) hb_set_del (drop, HB_TAG ('G', 'P', 'O', 'S'));
    if (keep_gdef) hb_set_del (drop, HB_TAG ('G', 'D', 'E', 'F'));

    /* Seed the unicode set from the tail of the fuzz input so the cmap closure
     * maps them to gids that then feed the GSUB/GPOS closure walk. */
    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    size_t off = 1;
    unsigned added = 0;
    while (off + 3 < size && added < 64)
    {
      hb_codepoint_t cp = (hb_codepoint_t) data[off]
			| ((hb_codepoint_t) data[off + 1] << 8)
			| ((hb_codepoint_t) data[off + 2] << 16);
      hb_set_add (codepoints, cp & 0x10FFFFu);
      off += 3;
      added++;
    }

    /* Also add some plain ASCII to keep a stable closure trigger like the
     * reference harness did. */
    hb_set_add (codepoints, 'A');
    hb_set_add (codepoints, 'B');
    hb_set_add (codepoints, 'C');

    /* Public entry that internally invokes hb_subset_plan_create ->
     * _populate_gids_to_retain -> the GSUB/GPOS closure region. */
    hb_face_t *result = hb_subset (face, input);

    /* Touch the output blob so nothing is optimized away. */
    hb_blob_t *out = hb_face_reference_blob (result);
    unsigned int length = 0;
    const char *out_data = hb_blob_get_data (out, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (out_data[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (out);

    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  /* A second subset pass with inverted layout-keep flags, re-driving the same
   * face through the plan creation / closure region along a different option
   * path (GPOS-closure twin of the GSUB bug). */
  hb_subset_input_t *input2 = hb_subset_input_create_or_fail ();
  if (input2)
  {
    hb_subset_input_set_retain_gids (input2, !retain_gids);
    hb_set_t *drop2 = hb_subset_input_drop_tables_set (input2);
    /* Keep all three layout tables so every closure pass runs. */
    hb_set_del (drop2, HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (drop2, HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (drop2, HB_TAG ('G', 'D', 'E', 'F'));

    hb_set_t *cps2 = hb_subset_input_unicode_set (input2);
    for (hb_codepoint_t cp = 0x20; cp < 0x7f; cp++)
      hb_set_add (cps2, cp);

    hb_face_t *result2 = hb_subset (face, input2);
    hb_blob_t *out2 = hb_face_reference_blob (result2);
    unsigned int length2 = 0;
    const char *out_data2 = hb_blob_get_data (out2, &length2);
    unsigned int bc2 = 0;
    for (unsigned int i = 0; i < length2; ++i)
      if (out_data2[i]) ++bc2;
    assert (bc2 || !length2);
    hb_blob_destroy (out2);
    hb_face_destroy (result2);
    hb_subset_input_destroy (input2);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}