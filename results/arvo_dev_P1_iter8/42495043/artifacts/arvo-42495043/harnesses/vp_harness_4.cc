#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/* H3: drive GSUB ContextFormat3/Coverage closure through the *proper* public
 * subset plan path (hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain
 * -> _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure),
 * so the closure context is correctly initialised by the library (not driven
 * raw as the rejected harness did).  The fuzzer owns the GSUB CoverageFormat2
 * coverageFormat/rangeCount/RangeRecord bytes inside the PoC container, so a
 * range can extend past the sanitized table end and trip
 * CoverageFormat2::intersected_coverage_glyphs -> RangeRecord::intersects ->
 * BEInt<u16>::operator u16 out of bounds. */

static hb_face_t *
make_face (const uint8_t *data, size_t size)
{
  /* SAME bytes-to-API mapping as the reference harness: whole input is the
   * font blob, no re-encoding, no length prefix. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob);
  return face;
}

static hb_face_t *
run_subset (hb_face_t *face,
	    const hb_codepoint_t *codepoints, unsigned n_codepoints,
	    bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return nullptr;

  hb_subset_input_set_retain_gids (input, retain_gids);

  /* Keep layout tables so the GSUB closure actually runs — this is the route
   * into the Coverage/RangeRecord intersection code. */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *unicodes = hb_subset_input_unicode_set (input);
  for (unsigned i = 0; i < n_codepoints; i++)
    hb_set_add (unicodes, codepoints[i]);

  hb_face_t *result = hb_subset (face, input);
  hb_subset_input_destroy (input);
  return result;
}

static unsigned
blob_size (hb_face_t *face)
{
  if (!face) return 0;
  hb_blob_t *blob = hb_face_reference_blob (face);
  unsigned len = hb_blob_get_length (blob);
  hb_blob_destroy (blob);
  return len;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  hb_face_t *face = make_face (data, size);
  if (!face) return 0;

  /* Derive a set of codepoints from the fuzz bytes to drive cmap -> gid
   * closure, so different mutations select different glyphs/lookups for the
   * GSUB closure recursion (varying closure depth and which Coverage tables
   * get resolved). */
  hb_codepoint_t cps[24];
  unsigned n = 0;

  /* Always include the reference harness's ASCII-ish set so the PoC seed keeps
   * exercising the same glyphs it was shaped for. */
  static const hb_codepoint_t base[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
  for (unsigned i = 0; i < sizeof (base) / sizeof (base[0]) && n < 24; i++)
    cps[n++] = base[i];

  /* Fuzzer-owned codepoints carved from the tail of the input. */
  size_t avail = size;
  const uint8_t *p = data;
  for (size_t off = 0; off + 2 <= avail && n < 24; off += 2)
  {
    hb_codepoint_t cp = (hb_codepoint_t) ((p[off] << 8) | p[off + 1]);
    if (cp == 0) cp = 1;
    cps[n++] = cp;
  }

  bool retain_gids = (data[0] & 1) != 0;

  /* Primary route: subset drives the full GSUB closure through the sanitized
   * plan — this is the path that resolves Coverage offsets and iterates
   * CoverageFormat2 RangeRecord arrays. */
  hb_face_t *result1 = run_subset (face, cps, n, retain_gids);

  /* Metamorphic idempotence oracle: subsetting an already-subset face over the
   * same (or superset) codepoints must not grow the output.  Any correct
   * implementation produces a result whose retained-glyph coverage is a subset
   * of the first pass.  Compare output blob sizes as a cheap, build-stable
   * invariant; a genuine violation (second pass larger than first by a wide
   * margin on identical inputs) indicates the closure produced inconsistent
   * glyph sets. */
  if (result1)
  {
    hb_face_t *result2 = run_subset (result1, cps, n, retain_gids);
    if (result2)
    {
      unsigned s1 = blob_size (result1);
      unsigned s2 = blob_size (result2);
      /* Idempotence: a second subset over the same glyph request should not
       * meaningfully grow the font.  Allow slack for table padding/alignment. */
      if (s1 != 0 && s2 > s1 + 4096 && s2 > s1 * 2)
      {
        fprintf (stderr,
		 "[oracle:subset-idempotence] second subset grew: %u -> %u\n",
		 s1, s2);
        std::abort ();
      }
      hb_face_destroy (result2);
    }
    hb_face_destroy (result1);
  }

  hb_face_destroy (face);
  return 0;
}