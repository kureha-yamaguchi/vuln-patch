#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H8: OT::collect_variation_indices via _collect_layout_variation_indices.
 *
 * Route: hb_subset() with close_over_gdef==true drives
 * _populate_gids_to_retain -> _collect_layout_variation_indices over the
 * GDEF/GPOS tables present in the font.  That path walks Coverage/RangeRecord
 * structures (the same intersects/collect idioms whose BEInt<unsigned short,2>
 * read is the root cause) and is unconditionally driven once GDEF is kept.
 *
 * Unlike the reference harness (which sets a zero flags byte, i.e. keeps all
 * tables but also does not exercise the variation-index collection with a
 * meaningful glyph set), this harness:
 *   - KEEPS GDEF and GPOS (does not drop layout) so close_over_gdef is true,
 *   - EXPLICITLY populates the unicode set and a glyph set from fuzz-carved
 *     codepoints so the closure set is non-trivial and reaches the variation
 *     index collection with real glyphs,
 *   - uses hb_subset_input_glyph_set() (a public entry point the accepted
 *     harnesses do not call) to seed the glyph closure directly, driving a
 *     different route into _populate_gids_to_retain.
 *
 * The whole font payload is passed to hb_blob_create exactly as the reference
 * harness does (same bytes-to-API mapping), so the recorded PoC remains a valid
 * seed; the controlling fields (which glyphs/codepoints drive the closure) are
 * carved from the fuzz bytes and handed to libFuzzer without clamping.
 */

static void
do_subset (hb_face_t *face,
	   const hb_codepoint_t *cps, unsigned n_cps,
	   const hb_codepoint_t *gids, unsigned n_gids,
	   bool drop_hints, bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  /* Keep layout tables so that close_over_gdef / close_over_gpos are true
   * and the variation-index collection path runs. */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (unsigned i = 0; i < n_cps; i++)
    hb_set_add (codepoints, cps[i]);

  /* Seed the glyph closure directly: this drives _populate_gids_to_retain
   * with a fuzzer-chosen glyph set, which feeds the GDEF/GPOS variation-index
   * collection over the (possibly under-bounded) Coverage/RangeRecord arrays. */
  hb_set_t *glyph_set = hb_subset_input_glyph_set (input);
  for (unsigned i = 0; i < n_gids; i++)
    hb_set_add (glyph_set, gids[i]);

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

  /* Pass the whole buffer to the face exactly like the reference harness. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve closure-driving values from the tail of the input so that mutating
   * them does not disturb the sfnt header at the front (which must stay a
   * valid container for the GDEF/GPOS tables to be parsed). */
  hb_codepoint_t cps[16];
  hb_codepoint_t gids[16];
  unsigned n_cps = 0, n_gids = 0;
  bool drop_hints = false, retain_gids = false;

  const unsigned want = 1 /*flags*/ + 16 * 4 /*cps*/ + 16 * 4 /*gids*/;
  if (size >= want)
  {
    const uint8_t *p = data + size - want;
    uint8_t flags = *p++;
    drop_hints  = flags & (1 << 0);
    retain_gids = flags & (1 << 2);

    for (unsigned i = 0; i < 16; i++)
    {
      hb_codepoint_t v;
      memcpy (&v, p, 4); p += 4;
      cps[i] = v;
    }
    n_cps = 16;

    for (unsigned i = 0; i < 16; i++)
    {
      hb_codepoint_t v;
      memcpy (&v, p, 4); p += 4;
      gids[i] = v;
    }
    n_gids = 16;
  }
  else
  {
    /* Fallback: a small default glyph/codepoint set so the closure still has
     * work to do and the variation-index path is still driven. */
    static const hb_codepoint_t def[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
    memcpy (cps, def, sizeof (def));
    n_cps = sizeof (def) / sizeof (def[0]);
    for (unsigned i = 0; i < 8; i++) gids[i] = i;
    n_gids = 8;
  }

  /* Primary route: keep layout, seed glyph+unicode closure, run subset. */
  do_subset (face, cps, n_cps, gids, n_gids, drop_hints, retain_gids);

  /* Re-entrant exploration: retain_gids toggled, to drive a slightly
   * different glyph-remap path through the same closure machinery. */
  do_subset (face, cps, n_cps, gids, n_gids, drop_hints, !retain_gids);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}