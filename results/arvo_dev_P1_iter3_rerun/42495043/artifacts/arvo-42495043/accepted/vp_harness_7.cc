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

/* Feature-driven closure route: walk GSUB features -> their lookups,
 * collect glyphs per lookup (coverage iteration incl. CoverageFormat1),
 * then run substitute closure restricted to those lookups, seeded with
 * glyph ids carved unclamped from the fuzz tail. */
static void
featureClosure (hb_face_t *face, const uint8_t *data, size_t size)
{
  const hb_tag_t gsub = HB_TAG ('G', 'S', 'U', 'B');

  hb_set_t *features = hb_set_create ();
  hb_ot_layout_collect_features (face, gsub, nullptr, nullptr, nullptr, features);

  hb_set_t *lookups = hb_set_create ();
  hb_codepoint_t fi = HB_SET_VALUE_INVALID;
  unsigned guard = 0;
  while (hb_set_next (features, &fi) && guard++ < 64)
  {
    unsigned idx[32];
    unsigned count = 32;
    hb_ot_layout_feature_get_lookups (face, gsub, fi, 0, &count, idx);
    for (unsigned i = 0; i < count && i < 32; i++)
      hb_set_add (lookups, idx[i]);
  }

  /* Per-lookup glyph collection over coverage tables. */
  hb_codepoint_t li = HB_SET_VALUE_INVALID;
  guard = 0;
  while (hb_set_next (lookups, &li) && guard++ < 64)
  {
    hb_set_t *before = hb_set_create ();
    hb_set_t *in = hb_set_create ();
    hb_set_t *after = hb_set_create ();
    hb_set_t *out = hb_set_create ();
    hb_ot_layout_lookup_collect_glyphs (face, gsub, li, before, in, after, out);
    hb_set_destroy (before);
    hb_set_destroy (in);
    hb_set_destroy (after);
    hb_set_destroy (out);
  }

  /* Seed glyphs from the fuzz tail, whole 16-bit range. */
  hb_set_t *seed = hb_set_create ();
  hb_set_add (seed, 0);
  if (size >= 8)
  {
    const uint8_t *t = data + size - 8;
    for (unsigned i = 0; i < 4; i++)
      hb_set_add (seed, (hb_codepoint_t) ((t[2 * i] << 8) | t[2 * i + 1]));
  }

  hb_set_t *glyphs = hb_set_create ();
  hb_set_union (glyphs, seed);

  if (!hb_set_is_empty (lookups))
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  /* Oracle: closure must only grow the glyph set. */
  if (hb_set_get_population (glyphs) < hb_set_get_population (seed))
  {
    fprintf (stderr, "[oracle:closure-shrink] closure output smaller than seed\n");
    abort ();
  }
  hb_codepoint_t g = HB_SET_VALUE_INVALID;
  while (hb_set_next (seed, &g))
    if (!hb_set_has (glyphs, g))
    {
      fprintf (stderr, "[oracle:closure-drop] seed glyph %u dropped by closure\n", g);
      abort ();
    }

  hb_set_destroy (glyphs);
  hb_set_destroy (seed);
  hb_set_destroy (lookups);
  hb_set_destroy (features);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  hb_set_t *output = hb_set_create ();
  hb_face_collect_unicodes (face, output);
  hb_set_destroy (output);

  /* New route first: feature -> lookup -> closure. */
  featureClosure (face, data, size);

  uint8_t flags[1] = {0};
  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };

  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t),
	     flags[0] & 1, flags[0] & 2, flags[0] & 4);

  hb_codepoint_t text_from_data[16];
  if (size > sizeof (text_from_data) + sizeof (flags)) {
    memcpy (text_from_data,
	    data + size - sizeof (text_from_data),
	    sizeof (text_from_data));
    memcpy (flags,
	    data + size - sizeof (text_from_data) - sizeof (flags),
	    sizeof (flags));
    unsigned int text_size = sizeof (text_from_data) / sizeof (hb_codepoint_t);
    trySubset (face, text_from_data, text_size,
	       flags[0] & 1, flags[0] & 2, flags[0] & 4);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}