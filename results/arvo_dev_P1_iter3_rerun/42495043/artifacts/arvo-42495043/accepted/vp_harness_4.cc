#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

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
    const char *data = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (data[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (blob);
  }
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

/* New route: per-lookup GSUB closure, seeded from fuzz-controlled glyph set.
 * Each lookup is entered directly so that Context / ChainContext subtables
 * with inflated inputCount / lookupCount are walked via
 * context_closure_recurse_lookups independently of the subset plan. */
static void
tryPerLookupClosure (hb_face_t *face, const uint8_t *data, size_t size)
{
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				nullptr, nullptr, nullptr, lookups);

  unsigned num_glyphs = hb_face_get_glyph_count (face);
  unsigned cap = num_glyphs < 4096 ? num_glyphs : 4096;

  /* Seed glyphs: either all (up to cap) or a fuzz-chosen subset from tail. */
  hb_set_t *seed = hb_set_create ();
  bool all = size == 0 || (data[size - 1] & 1);
  if (all)
  {
    for (unsigned g = 0; g < cap; g++) hb_set_add (seed, g);
  }
  else
  {
    hb_set_add (seed, 0);
    size_t n = size < 64 ? size : 64;
    for (size_t i = 0; i + 1 < n; i += 2)
    {
      hb_codepoint_t g = ((hb_codepoint_t) data[size - 1 - i] << 8) | data[size - 2 - i];
      hb_set_add (seed, g);
    }
  }

  hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
  unsigned iter = 0;
  while (hb_set_next (lookups, &lookup_index) && iter++ < 256)
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Whole-table closure with explicit lookup set. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
  }

  /* And without a lookup filter (all lookups by index). */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (seed);
  hb_set_destroy (lookups);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  tryPerLookupClosure (face, data, size);

  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };

  /* Keep layout, also exercise retain_gids mode. */
  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t),
	     false, false, true);

  hb_codepoint_t text_from_data[16];
  uint8_t flags[1] = {0};
  if (size > sizeof (text_from_data) + sizeof (flags)) {
    memcpy (text_from_data,
	    data + size - sizeof (text_from_data),
	    sizeof (text_from_data));
    memcpy (flags,
	    data + size - sizeof (text_from_data) - sizeof (flags),
	    sizeof (flags));
    unsigned int text_size = sizeof (text_from_data) / sizeof (hb_codepoint_t);
    trySubset (face, text_from_data, text_size,
	       flags[0] & 1, false, flags[0] & 4);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}