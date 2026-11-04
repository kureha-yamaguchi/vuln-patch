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

static hb_set_t *
copy_set (const hb_set_t *seed)
{
  hb_set_t *s = hb_set_create ();
  hb_set_union (s, seed);
  return s;
}

/* Drive GSUB closure directly: every lookup type's closure() (incl. SingleSubst
 * coverage iteration) walks the coverage tables without the subset planner. */
static void
tryClosure (hb_face_t *face, const uint8_t *data, size_t size)
{
  hb_set_t *seed = hb_set_create ();
  unsigned num_glyphs = hb_face_get_glyph_count (face);
  if (num_glyphs)
    hb_set_add_range (seed, 0, num_glyphs - 1);

  /* Extra seed glyph ids carved from the data tail (full 16-bit range). */
  if (size >= 8)
  {
    const uint8_t *t = data + size - 8;
    for (unsigned i = 0; i + 1 < 8; i += 2)
      hb_set_add (seed, ((unsigned) t[i] << 8) | t[i + 1]);
  }

  /* All lookups at once (lookups == nullptr path). */
  {
    hb_set_t *glyphs = copy_set (seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Each lookup individually, so SingleSubst subtables see the full glyph set
   * as the parent active set without earlier lookups altering state. */
  unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
  if (lookup_count > 512) lookup_count = 512;
  for (unsigned i = 0; i < lookup_count; i++)
  {
    hb_set_t *glyphs = copy_set (seed);
    hb_ot_layout_lookup_substitute_closure (face, i, glyphs);
    hb_set_destroy (glyphs);
  }

  /* A lookup index chosen by the data (unclamped). */
  if (size >= 10)
  {
    unsigned idx = ((unsigned) data[size - 10] << 8) | data[size - 9];
    hb_set_t *glyphs = copy_set (seed);
    hb_ot_layout_lookup_substitute_closure (face, idx, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Collected lookups set, same as the subset planner uses. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB, nullptr, nullptr, nullptr, lookups);
    hb_set_t *glyphs = copy_set (seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Small seed (only notdef + data glyphs) for different filter outcomes. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (size_t i = 0; i + 1 < size && i < 32; i += 2)
      hb_set_add (glyphs, ((unsigned) data[i] << 8) | data[i + 1]);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (seed);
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

  tryClosure (face, data, size);

  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t), false, false, false);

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
	       flags[0] & 1, flags[0] & 2, flags[0] & 4);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}