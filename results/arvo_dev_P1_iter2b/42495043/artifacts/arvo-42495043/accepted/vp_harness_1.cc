#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Drive the GSUB substitution-closure path directly through the public
 * layout API, independent of the subset planner. This reaches
 * hb_ot_layout_lookups_substitute_closure -> SubstLookup::closure ->
 * ContextFormat3::closure -> context_closure_lookup ->
 * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects -> BEInt::operator unsigned short. */
static void
tryLayoutClosure (hb_face_t *face, const hb_codepoint_t *seed, unsigned seed_len)
{
  /* Collect all GSUB lookups and run the whole-table closure with a
   * seed glyph set, forcing the closure machinery to walk Coverage and
   * RangeRecord arrays of attacker-controlled (possibly truncated) data. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
                                HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr,
                                lookups);

  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  for (unsigned i = 0; i < seed_len; i++)
    hb_set_add (glyphs, seed[i]);

  /* First: whole-table closure (iterates over all lookups). */
  hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  /* Second: per-lookup closure, a sibling entry point that reaches the
   * same SubstLookup::closure dispatch but via a different caller. */
  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
  {
    hb_set_t *g2 = hb_set_create ();
    hb_set_add (g2, 0);
    for (unsigned i = 0; i < seed_len; i++)
      hb_set_add (g2, seed[i]);
    hb_ot_layout_lookup_substitute_closure (face, li, g2);
    hb_set_destroy (g2);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);
}

static void
trySubset (hb_face_t *face,
           const hb_codepoint_t text[],
           int text_length,
           bool drop_hints,
           bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  /* Always keep the layout tables so the GSUB closure path runs during
   * hb_subset_plan_create -> _populate_gids_to_retain. */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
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

  /* Keep the reference harness bytes->API mapping intact: the whole
   * (data, size) buffer is the font blob. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Derive subset flags and a seed glyph set from the tail of the input,
   * so mutations drive distinct closure start states. */
  uint8_t flags = 0;
  hb_codepoint_t seed[16];
  unsigned seed_len = 0;

  if (size >= 1)
    flags = data[0];

  /* Build a seed glyph set from the trailing bytes (glyph ids). */
  if (size > sizeof (seed) + 1)
  {
    const uint8_t *p = data + size - sizeof (seed);
    for (unsigned i = 0; i + 1 < sizeof (seed); i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) (p[i] | (p[i + 1] << 8));
      seed[seed_len++] = g;
    }
  }
  else
  {
    /* Fallback seed set covering common low glyph ids. */
    for (hb_codepoint_t g = 0; g < 8; g++)
      seed[seed_len++] = g;
  }

  /* Direct layout-closure route into the crash region. */
  tryLayoutClosure (face, seed, seed_len);

  /* Subset route: hb_subset -> hb_subset_plan_create ->
   * _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features. */
  bool drop_hints  = flags & (1 << 0);
  bool retain_gids = flags & (1 << 2);

  /* A fixed printable seed (as in the reference harness) ... */
  const hb_codepoint_t text[] =
      {
        'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
        '3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t),
             drop_hints, retain_gids);

  /* ... and the data-derived seed glyph set as codepoints. */
  if (seed_len)
    trySubset (face, seed, (int) seed_len, !drop_hints, !retain_gids);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}