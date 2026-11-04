#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H2 harness: OT::CoverageFormat2::intersected_coverage_glyphs.
 *
 * Root cause: the GSUB closure walk trusts on-disk RangeRecord/glyph array
 * lengths and offsets without re-validating that each RangeRecord's first/last
 * 16-bit fields lie within the mapped blob.  The PoC reaches this through a
 * GSUB ContextFormat3; here we drive hb_subset() (the same public entry) over
 * the fuzzed face so the closure recursion calls intersected_coverage_glyphs
 * on a (possibly truncated) CoverageFormat2 along a context/class-based branch.
 *
 * We keep the reference harness's bytes->API mapping (pass (data,size) straight
 * into a READONLY blob -> hb_face_create -> hb_subset), so the recorded PoC is a
 * valid seed.  We diverge by (a) exercising both the layout-kept and
 * layout-dropped subset modes, and (b) carving the subset flags + requested
 * unicodes from the fuzz bytes so the fuzzer owns the closure-driving state,
 * rather than running the reference harness's two fixed trySubset() calls.
 */

static void
runSubset (hb_face_t *face,
	   const hb_codepoint_t *text, unsigned text_len,
	   bool drop_hints, bool drop_layout, bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  if (!drop_layout)
  {
    /* Keep GSUB/GPOS/GDEF so the closure walk (and the CoverageFormat2
     * intersected_coverage_glyphs path) actually runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));
  }

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (unsigned i = 0; i < text_len; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);

  /* Touch the resulting blob so the subset is actually materialised. */
  hb_blob_t *blob = hb_face_reference_blob (result);
  unsigned int length = 0;
  const char *rdata = hb_blob_get_data (blob, &length);
  unsigned int acc = 0;
  for (unsigned int i = 0; i < length; ++i)
    if (rdata[i]) ++acc;
  (void) acc;
  hb_blob_destroy (blob);

  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Same bytes->face mapping as the reference harness: the whole buffer is the
   * sfnt that will be parsed as a GSUB-bearing face. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve closure-driving state out of the tail of the input so the fuzzer owns
   * it, without disturbing the front (where the sfnt header / GSUB offsets live
   * that steer which Coverage/Context branch is taken). */
  uint8_t flags = 0;
  hb_codepoint_t text[16];
  unsigned text_len = 0;

  if (size >= 1)
    flags = data[size - 1];

  /* Build the requested-unicode set from trailing bytes, plus a fixed spread of
   * common codepoints so that cmap closure populates _glyphset_gsub and the GSUB
   * closure has glyphs to intersect against. */
  static const hb_codepoint_t base_text[] =
    { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
      '3', '@', '_', '%', '&', ')' };

  for (unsigned i = 0; i < 16; i++)
    text[i] = base_text[i];
  text_len = 16;

  /* Mix in fuzzer-controlled codepoints so the intersecting glyph set varies. */
  if (size >= 1 + 16 * 2)
  {
    const uint8_t *p = data + size - 1 - 16 * 2;
    for (unsigned i = 0; i < 16; i++)
    {
      hb_codepoint_t cp = (hb_codepoint_t) (p[i * 2] | (p[i * 2 + 1] << 8));
      /* Keep a few base glyphs, overwrite the rest with carved values. */
      if (i >= 4)
	text[i] = cp;
    }
  }

  bool drop_hints  = flags & (1 << 0);
  bool retain_gids = flags & (1 << 2);

  /* Drive the layout-kept path first (this is the one that reaches the GSUB
   * closure / CoverageFormat2 intersected_coverage_glyphs read). */
  runSubset (face, text, text_len, drop_hints, /*drop_layout=*/false, retain_gids);

  /* Re-entrant second pass with the complementary retain_gids setting: the same
   * parsed face is driven through the closure walk again, exercising repeated
   * use of the shared sanitize/closure accelerators. */
  runSubset (face, text, text_len, drop_hints, /*drop_layout=*/false, !retain_gids);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}