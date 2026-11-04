#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * Root cause: GSUB closure walks ContextFormat3 / Coverage tables during
 * glyph-set closure (hb_subset_plan_create -> _populate_gids_to_retain ->
 * _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure
 * -> ...closure()... -> context_closure_recurse_lookups ->
 *    intersected_coverage_glyphs -> RangeRecord::intersects ->
 *    BEInt<u16,2>::operator u16()), reading past a (sanitized but writable)
 * blob. The crash is a heap-buffer-overflow READ of 2 bytes while iterating
 * coverage/range records whose declared counts exceed the backing storage.
 *
 * This first harness takes the MOST DIRECT route: drive hb_subset() with
 * GSUB/GPOS/GDEF layout retention ENABLED so that the GSUB substitution
 * closure runs. The reference target drives it generically with mostly
 * default flags; here we force layout-on and exercise the closure with
 * both an empty and a populated glyph/unicode set, and with the public
 * low-level closure entry points directly, to open more routes into the
 * same region.
 *
 * Byte mapping is kept identical to the reference harness: the full
 * (data,size) buffer is handed to hb_blob_create as the font blob, with
 * no re-encoding, so the recorded PoC stays a valid seed.
 */

static void
run_subset (hb_face_t *face,
	    const hb_codepoint_t *text, unsigned text_len,
	    bool drop_hints, bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  /* Force layout tables to be RETAINED so the GSUB closure path runs.
   * This is the direct route to context_closure_recurse_lookups. */
  hb_set_t *drop = hb_subset_input_drop_tables_set (input);
  hb_set_del (drop, HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (drop, HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (drop, HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (unsigned i = 0; i < text_len; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);

  hb_blob_t *blob = hb_face_reference_blob (result);
  unsigned int length = 0;
  const char *bytes = hb_blob_get_data (blob, &length);
  unsigned int acc = 0;
  for (unsigned int i = 0; i < length; ++i)
    if (bytes[i]) ++acc;
  (void) acc;
  hb_blob_destroy (blob);

  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Direct route: run the low-level GSUB substitution closure, which
   * is exactly the call chain named in the crash stack
   * (hb_ot_layout_lookups_substitute_closure -> ... -> closure ->
   *  context_closure_recurse_lookups -> intersected_coverage_glyphs).
   * This bypasses the subset plumbing and attacks the region head-on. ---- */
  {
    /* Collect all GSUB lookups and run substitution closure over them with
     * a seed glyph set. Vary the seed from the fuzz input. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    /* Seed glyph set: notdef plus some glyphs derived from input bytes. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    if (size >= 2)
    {
      unsigned n = (unsigned) (data[0] | (data[1] << 8));
      /* cap to keep the closure iteration bounded */
      n &= 0xFFu;
      for (unsigned i = 0; i < n && (2u + 2u * i + 1u) < size; i++)
      {
	hb_codepoint_t g = (hb_codepoint_t) (data[2 + 2 * i] |
					     (data[2 + 2 * i + 1] << 8));
	hb_set_add (glyphs, g);
      }
    }

    /* Whole-table closure (lookups == collected set). */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    /* Also run per-lookup closure via the public single-lookup entry point,
     * iterating the collected lookup indices — another route into the same
     * closure dispatch machinery. */
    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &li) && guard++ < 512)
    {
      hb_set_t *g2 = hb_set_create ();
      hb_set_add (g2, 0);
      /* seed with current closed-over set too */
      hb_set_set (g2, glyphs);
      hb_ot_layout_lookup_substitute_closure (face, li, g2);
      hb_set_destroy (g2);
    }

    /* Re-entrant: run the full closure again on the already-grown set to
     * probe idempotence/stability of the closure fixpoint. */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* ---- Route via the subset plan (hb_subset -> hb_subset_plan_create ->
   * _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features),
   * which is the call chain recorded in the original allocation trace. ---- */
  {
    /* Default-ish static glyph seeds, layout forced on. */
    static const hb_codepoint_t text[] =
    {
      'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
      '3', '@', '_', '%', '&', ')', '*', '$', '!'
    };
    run_subset (face, text, sizeof (text) / sizeof (text[0]),
		false, false);

    /* Empty unicode set: forces closure to run over just notdef, exercising
     * the closure machinery with a minimal seed. */
    run_subset (face, nullptr, 0, true, true);

    /* Input-derived glyph/unicode seeds, mirroring the reference harness's
     * tail-bytes carving so the PoC seed stays meaningful, but with layout
     * retention forced on (the reference leaves it default). */
    hb_codepoint_t text_from_data[16];
    uint8_t flags[1] = {0};
    if (size > sizeof (text_from_data) + sizeof (flags))
    {
      memcpy (text_from_data,
	      data + size - sizeof (text_from_data),
	      sizeof (text_from_data));
      memcpy (flags,
	      data + size - sizeof (text_from_data) - sizeof (flags),
	      sizeof (flags));
      bool drop_hints  = flags[0] & (1 << 0);
      bool retain_gids = flags[0] & (1 << 2);
      run_subset (face, text_from_data,
		  sizeof (text_from_data) / sizeof (text_from_data[0]),
		  drop_hints, retain_gids);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}