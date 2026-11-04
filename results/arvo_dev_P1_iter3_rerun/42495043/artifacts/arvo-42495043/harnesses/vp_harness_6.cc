#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

#include <cstdint>
#include <cstddef>

static const hb_tag_t kGSUB = HB_TAG ('G', 'S', 'U', 'B');

/* Does the face actually carry a GSUB table?  Uses hb_face_get_table_tags. */
static bool
face_has_gsub (hb_face_t *face)
{
  hb_tag_t tags[32];
  unsigned offset = 0;
  unsigned count = 32;
  while ((hb_face_get_table_tags (face, offset, &count, tags), count))
  {
    for (unsigned i = 0; i < count; i++)
      if (tags[i] == kGSUB) return true;
    offset += count;
    count = 32;
  }
  return false;
}

/* Subset route: the unicode set is the face's whole cmap coverage (plus
 * fuzz-chosen codepoints), so the glyph set entering the GSUB closure is as
 * wide as the font allows.  This maximises the number of ContextFormat3
 * coverages (Format1 glyphArray / Format2 RangeRecord) that intersect and are
 * walked by intersected_coverage_glyphs. */
static void
subset_with_cmap_unicodes (hb_face_t *face,
			   const hb_set_t *cmap_unicodes,
			   const hb_codepoint_t *extra, unsigned extra_len,
			   uint8_t flags)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, flags & 1);
  hb_subset_input_set_retain_gids (input, (flags >> 2) & 1);

  /* Always keep layout: we want the GSUB closure inside the plan. */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  hb_set_union (codepoints, cmap_unicodes);
  for (unsigned i = 0; i < extra_len; i++)
    hb_set_add (codepoints, extra[i]);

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

  /* Collect the cmap's codepoints; these seed the subset closure. */
  hb_set_t *cmap_unicodes = hb_set_create ();
  hb_face_collect_unicodes (face, cmap_unicodes);

  bool gsub_present = face_has_gsub (face);

  /* Feature indices of GSUB: walked through the same accelerator that the
   * subset plan uses later for prune_features. */
  hb_set_t *features = hb_set_create ();
  hb_ot_layout_collect_features (face, kGSUB, nullptr, nullptr, nullptr, features);

  /* Carve auxiliary knobs from the tail (font bytes are passed untouched). */
  uint8_t flags = 0;
  hb_codepoint_t extra[16];
  unsigned extra_len = 0;
  if (size > sizeof (extra) + 1)
  {
    memcpy (extra, data + size - sizeof (extra), sizeof (extra));
    flags = data[size - sizeof (extra) - 1];
    extra_len = sizeof (extra) / sizeof (extra[0]);
  }

  /* Route 1: hb_subset with the full cmap unicode set. */
  subset_with_cmap_unicodes (face, cmap_unicodes, extra, extra_len, flags);

  /* Route 2: per-lookup closure seeded with every glyph of the face, so every
   * ContextFormat3 coverage (incl. CoverageFormat1 glyphArray) is entered. */
  if (gsub_present)
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, kGSUB, nullptr, nullptr, nullptr, lookups);

    unsigned num_glyphs = hb_face_get_glyph_count (face);
    if (num_glyphs > 65536) num_glyphs = 65536;

    hb_set_t *seed = hb_set_create ();
    for (unsigned g = 0; g < num_glyphs; g++)
      hb_set_add (seed, g);
    if (hb_set_is_empty (seed))
      hb_set_add (seed, 0);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned budget = 64;
    while (budget-- && hb_set_next (lookups, &li))
    {
      hb_set_t *glyphs = hb_set_create ();
      hb_set_set (glyphs, seed);
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

      /* Oracle: closure only ever adds glyphs; the seed must survive. */
      if (!hb_set_has (glyphs, 0))
      {
	fprintf (stderr, "[oracle:closure-monotone] lookup %u dropped seed glyph 0\n", li);
	std::abort ();
      }
      hb_set_destroy (glyphs);
    }

    /* Whole-table closure starting from the cmap glyphs only. */
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (unsigned i = 0; i < extra_len; i++)
      hb_set_add (glyphs, extra[i] & 0xFFFFu);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    if (!hb_set_has (glyphs, 0))
    {
      fprintf (stderr, "[oracle:closure-monotone] lookups closure dropped glyph 0\n");
      std::abort ();
    }
    hb_set_destroy (glyphs);

    hb_set_destroy (seed);
    hb_set_destroy (lookups);
  }

  hb_set_destroy (features);
  hb_set_destroy (cmap_unicodes);
  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}