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

/* H2: drive GSUB closure directly, per lookup (SingleSubst coverage
 * iteration) and over fuzz-chosen lookup sets. */
static void
tryClosure (hb_face_t *face, const uint8_t *data, size_t size)
{
  unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
  unsigned num_glyphs = hb_face_get_glyph_count (face);

  /* Seed glyph set: notdef plus a dense prefix so the active-glyph filter
   * passes, plus fuzz-chosen glyph ids carved from the tail. */
  hb_set_t *seed = hb_set_create ();
  hb_set_add (seed, 0);
  unsigned dense = num_glyphs < 2048 ? num_glyphs : 2048;
  if (dense) hb_set_add_range (seed, 0, dense - 1);
  size_t tail = size < 64 ? size : 64;
  for (size_t i = 0; i + 1 < tail; i += 2)
  {
    const uint8_t *p = data + size - tail + i;
    hb_set_add (seed, (hb_codepoint_t) ((p[0] << 8) | p[1]));
  }

  /* 1) Every lookup individually (bounded). */
  unsigned max_lookups = lookup_count < 256 ? lookup_count : 256;
  for (unsigned i = 0; i < max_lookups; i++)
  {
    hb_set_t *glyphs = hb_set_copy (seed);
    hb_ot_layout_lookup_substitute_closure (face, i, glyphs);
    hb_set_destroy (glyphs);
  }

  /* 2) Fuzz-chosen lookup indices (unclamped 16-bit range). */
  hb_set_t *lookups = hb_set_create ();
  size_t head = size < 32 ? size : 32;
  for (size_t i = 0; i + 1 < head; i += 2)
  {
    unsigned idx = (data[i] << 8) | data[i + 1];
    hb_set_add (lookups, idx);
    if (lookup_count) hb_set_add (lookups, idx % lookup_count);
  }
  {
    hb_set_t *glyphs = hb_set_copy (seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
  }
  for (hb_codepoint_t idx = HB_SET_VALUE_INVALID; hb_set_next (lookups, &idx);)
  {
    hb_set_t *glyphs = hb_set_copy (seed);
    hb_ot_layout_lookup_substitute_closure (face, idx, glyphs);
    hb_set_destroy (glyphs);
  }

  /* 3) All lookups (nullptr) and all collected lookups. */
  {
    hb_set_t *glyphs = hb_set_copy (seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }
  {
    hb_set_t *collected = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB, nullptr, nullptr, nullptr, collected);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_ot_layout_lookups_substitute_closure (face, collected, glyphs);
    /* Re-entrant: run again on the grown glyph set. */
    hb_ot_layout_lookups_substitute_closure (face, collected, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (collected);
  }

  hb_set_destroy (lookups);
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

  uint8_t flags[1] = {0};
  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };

  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t), false, false, false);

  /* Direct GSUB closure route (SingleSubst coverage iteration etc). */
  tryClosure (face, data, size);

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
	       flags[0] & 1, false, flags[0] & 4);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}