#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive OT::closure (SingleSubstFormat coverage iteration) directly via
 * hb_ot_layout_lookups_substitute_closure / hb_ot_layout_lookup_substitute_closure.
 *
 * Root cause: the SingleSubst closure iterates '(this+coverage)' reading
 * RangeRecord/glyphArray BEInt<unsigned short> fields with the table-declared
 * count, without re-validating against the sanitized blob extent. A malformed
 * coverage (lie count / truncated array) overreads.
 *
 * We take the PoC bytes-to-API mapping unchanged (data,size -> hb_face_create)
 * and then diverge: instead of only hb_subset, we also directly invoke the
 * substitute-closure public entry points, letting carved fuzz bytes pick which
 * lookups to close over and seed glyphs, giving the fix no chance to clamp.
 */

static void
run_substitute_closure (hb_face_t *face,
			const uint8_t *ctl, size_t ctl_len)
{
  /* Close over ALL lookups (nullptr lookups set): walks every GSUB subtable,
     including SingleSubst, reaching OT::closure -> coverage iteration. */
  {
    hb_set_t *glyphs = hb_set_create ();
    /* Seed glyphs from control bytes so the coverage filter has active glyphs. */
    for (size_t i = 0; i + 1 < ctl_len; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((ctl[i] << 8) | ctl[i + 1]);
      hb_set_add (glyphs, g);
    }
    /* Also always add a few low glyphs to guarantee non-empty active set. */
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 2);

    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Close over a specific, fuzz-chosen lookup index via the per-lookup entry. */
  {
    hb_set_t *lookups = hb_set_create ();
    for (size_t i = 0; i + 1 < ctl_len; i += 2)
    {
      unsigned idx = (unsigned) ((ctl[i] << 8) | ctl[i + 1]);
      hb_set_add (lookups, idx);
    }
    /* Make sure low lookup indices are present too. */
    hb_set_add (lookups, 0);
    hb_set_add (lookups, 1);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 2);
    hb_set_add (glyphs, 3);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Per-lookup-index closure: drives OT::closure for one subtable directly. */
  {
    unsigned chosen = 0;
    if (ctl_len >= 2)
      chosen = (unsigned) ((ctl[0] << 8) | ctl[1]);

    for (unsigned li = 0; li < 8; li++)
    {
      hb_set_t *glyphs = hb_set_create ();
      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, 1);
      hb_set_add (glyphs, 2);
      /* Seed with one fuzz-chosen glyph to vary the active coverage filter. */
      if (ctl_len >= 4)
	hb_set_add (glyphs, (hb_codepoint_t) ((ctl[2] << 8) | ctl[3]));
      hb_ot_layout_lookup_substitute_closure (face, chosen + li, glyphs);
      hb_set_destroy (glyphs);
    }
  }
}

static void
trySubset (hb_face_t *face,
	   const hb_codepoint_t text[],
	   int text_length,
	   const uint8_t flags[1])
{
  bool drop_hints =  flags[0] & (1 << 0);
  bool drop_layout = flags[0] & (1 << 1);
  bool retain_gids = flags[0] & (1 << 2);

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
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a control region from the TAIL so it does not disturb the leading
     font bytes the PoC relies on. */
  size_t ctl_len = size < 64 ? size : 64;
  const uint8_t *ctl = data + (size - ctl_len);

  /* DIRECT ROUTE (H2): substitute-closure entry points walking SingleSubst
     coverage iteration without the subset planner's extra clamping. */
  run_substitute_closure (face, ctl, ctl_len);

  /* ANCHOR: also exercise the original subset path so the recorded PoC still
     reaches the GSUB closure through hb_subset. */
  {
    uint8_t flags[1] = {0};
    const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
    trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t), flags);

    hb_codepoint_t text_from_data[16];
    if (size > sizeof (text_from_data) + sizeof (flags))
    {
      memcpy (text_from_data,
	      data + size - sizeof (text_from_data),
	      sizeof (text_from_data));
      memcpy (flags,
	      data + size - sizeof (text_from_data) - sizeof (flags),
	      sizeof (flags));
      unsigned int text_size = sizeof (text_from_data) / sizeof (hb_codepoint_t);
      trySubset (face, text_from_data, text_size, flags);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}