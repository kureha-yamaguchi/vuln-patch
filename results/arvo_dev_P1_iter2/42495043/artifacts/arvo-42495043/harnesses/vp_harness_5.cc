#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

/*
 * Root-cause probe: Coverage / ClassDef reads inside GSUB context closure
 * (ContextFormat3 -> intersected_coverage_glyphs -> RangeRecord::intersects)
 * run past the sanitized GSUB blob.
 *
 * New route (before the hb_subset anchor):
 *   hb_face_get_table_tags -> hb_ot_layout_collect_features (per feature tag
 *   filter) -> hb_ot_layout_collect_lookups (per feature tag) ->
 *   hb_ot_layout_lookups_substitute_closure on a seed glyph set built with
 *   hb_set_union.  This drives the closure with lookup subsets and glyph
 *   seeds the subsetter never uses.
 * Oracle: substitute closure only ADDS glyphs, so the output must be a
 *   superset of the seed set.
 */

static bool
face_has_table (hb_face_t *face, hb_tag_t want)
{
  hb_tag_t tags[32];
  unsigned offset = 0;
  unsigned count = 32;
  while ((hb_face_get_table_tags (face, offset, &count, tags), count))
  {
    for (unsigned i = 0; i < count; i++)
      if (tags[i] == want) return true;
    offset += count;
    count = 32;
  }
  return false;
}

static void
check_superset (const hb_set_t *seed, const hb_set_t *out, const char *where)
{
  if (!hb_set_allocation_successful (seed) || !hb_set_allocation_successful (out))
    return;
  hb_codepoint_t g = HB_SET_VALUE_INVALID;
  while (hb_set_next (seed, &g))
  {
    if (!hb_set_has (out, g))
    {
      fprintf (stderr, "[oracle:closure-superset] %s dropped seed glyph %u\n",
	       where, g);
      std::abort ();
    }
  }
}

static void
closure_route (hb_face_t *face, const uint8_t *data, size_t size)
{
  const hb_tag_t gsub = HB_TAG ('G', 'S', 'U', 'B');
  if (!face_has_table (face, gsub)) return;

  /* Seed glyphs: a fixed low range plus a few glyph ids picked from the input tail. */
  hb_set_t *base = hb_set_create ();
  for (hb_codepoint_t g = 0; g < 64; g++)
    hb_set_add (base, g);
  hb_set_t *extra = hb_set_create ();
  if (size >= 8)
  {
    for (unsigned i = 0; i + 1 < 8; i += 2)
    {
      hb_codepoint_t g = ((hb_codepoint_t) data[size - 8 + i] << 8) | data[size - 7 + i];
      hb_set_add (extra, g);
    }
  }
  hb_set_t *seed = hb_set_create ();
  hb_set_union (seed, base);
  hb_set_union (seed, extra);

  static const hb_tag_t feature_tags[] = {
    HB_TAG ('c','c','m','p'), HB_TAG ('l','i','g','a'), HB_TAG ('c','a','l','t'),
    HB_TAG ('r','l','i','g'), HB_TAG ('l','o','c','l'), HB_TAG ('s','m','c','p'),
    HB_TAG ('i','n','i','t'), HB_TAG ('m','e','d','i'), HB_TAG ('f','i','n','a'),
    HB_TAG ('s','s','0','1'),
  };

  /* Per-feature route. */
  for (unsigned f = 0; f < sizeof (feature_tags) / sizeof (feature_tags[0]); f++)
  {
    hb_tag_t filter[2] = { feature_tags[f], HB_TAG_NONE };

    hb_set_t *feature_indices = hb_set_create ();
    hb_ot_layout_collect_features (face, gsub, nullptr, nullptr, filter, feature_indices);
    bool no_features = hb_set_is_empty (feature_indices);
    hb_set_destroy (feature_indices);
    if (no_features) continue;

    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, gsub, nullptr, nullptr, filter, lookups);
    if (!hb_set_is_empty (lookups))
    {
      hb_set_t *out = hb_set_create ();
      hb_set_union (out, seed);
      hb_ot_layout_lookups_substitute_closure (face, lookups, out);
      check_superset (seed, out, "per-feature");
      hb_set_destroy (out);
    }
    hb_set_destroy (lookups);
  }

  /* All features (unfiltered) collected through the feature API. */
  {
    hb_set_t *all_features = hb_set_create ();
    hb_ot_layout_collect_features (face, gsub, nullptr, nullptr, nullptr, all_features);
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, gsub, nullptr, nullptr, nullptr, lookups);
    hb_set_t *out = hb_set_create ();
    hb_set_union (out, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, out);
    check_superset (seed, out, "all-lookups");
    hb_set_destroy (out);
    hb_set_destroy (lookups);
    hb_set_destroy (all_features);
  }

  hb_set_destroy (seed);
  hb_set_destroy (extra);
  hb_set_destroy (base);
}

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
    const char *d = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (d[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (blob);
  }
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* New route into GSUB closure first. */
  closure_route (face, data, size);

  /* Anchor: same subset call as the reference harness. */
  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t), false, false, false);

  hb_codepoint_t text_from_data[16];
  uint8_t flags = 0;
  if (size > sizeof (text_from_data) + 1)
  {
    memcpy (text_from_data, data + size - sizeof (text_from_data), sizeof (text_from_data));
    flags = data[size - sizeof (text_from_data) - 1];
    trySubset (face, text_from_data, 16,
	       flags & 1, flags & 2, flags & 4);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}