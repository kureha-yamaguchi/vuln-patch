#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb.h"
#include "hb-ot.h"
#include "hb-subset.h"

/* failing-alloc.c exposes this to drive allocation-failure injection. */
extern "C" int alloc_state;

/*
 * Root-cause probe for the GSUB closure heap-buffer-overflow.
 *
 * The crash is reached when subsetting a font that keeps GSUB layout:
 *   hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain
 *             -> _gsub_closure_glyphs_lookups_features
 *             -> hb_ot_layout_lookups_substitute_closure
 *             -> ... ContextFormat3::closure -> context_closure_recurse_lookups
 *             -> intersected_coverage_glyphs -> RangeRecord::intersects
 *             -> BEInt<> read past the end of the sanitized blob.
 *
 * The reference subset harness drives hb_subset generically. Here we keep the
 * same bytes->face mapping (so the recorded PoC remains a valid seed) but we
 * additionally hammer the GSUB substitution-closure machinery directly through
 * the public hb-ot-layout API, exercising the same under-fuzzed call graph via
 * sibling entry points the generic harness never touches.
 */

static void
exercise_layout_closures (hb_face_t *face)
{
  /* Direct route into hb_ot_layout_lookups_substitute_closure (the frame
   * sitting just above the faulting closure path), bypassing the whole
   * subset-plan machinery. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr, lookups);

  /* Closure over the collected lookups as a whole. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (hb_codepoint_t g = 1; g < 16; g++)
      hb_set_add (glyphs, g);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Closure with a null lookup set -> iterate every lookup in GSUB. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 2);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Per-lookup substitution closure: sibling entry point
   * hb_ot_layout_lookup_substitute_closure, which also walks the
   * ContextFormat3 closure path per individual lookup index. */
  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li); )
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 3);
    hb_set_add (glyphs, 7);
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (lookups);
}

static void
try_subset (hb_face_t *face,
            const hb_codepoint_t *text, unsigned text_len,
            bool drop_hints, bool drop_layout, bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  if (!drop_layout)
  {
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));
  }

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (unsigned i = 0; i < text_len; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);

  /* Touch the resulting blob so lazy work is forced. */
  hb_blob_t *blob = hb_face_reference_blob (result);
  unsigned length = 0;
  const char *bdata = hb_blob_get_data (blob, &length);
  volatile unsigned acc = 0;
  for (unsigned i = 0; i < length; i++)
    acc += (unsigned char) bdata[i];
  (void) acc;
  hb_blob_destroy (blob);

  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = (int) size; /* see src/failing-alloc.c */

  /* Same bytes->face mapping as the reference harness: the whole input is the
   * font blob, no length prefix, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Quick generic API poke, like the reference harness. */
  {
    hb_set_t *output = hb_set_create ();
    hb_face_collect_unicodes (face, output);
    hb_set_destroy (output);
  }

  /* Drive the GSUB closure path directly through public layout API --- this is
   * the route the generic subset harness does not take. */
  exercise_layout_closures (face);

  /* Anchor: keep GSUB/GPOS/GDEF and subset, which is the exact path that the
   * recorded PoC crashes through. */
  const hb_codepoint_t fixed_text[] = {
    'A','B','C','D','E','X','Y','Z','1','2',
    '3','@','_','%','&',')','*','$','!'
  };
  try_subset (face, fixed_text,
              sizeof (fixed_text) / sizeof (fixed_text[0]),
              false, false, false);

  /* Vary the retention flags / codepoints from the fuzzed bytes to explore
   * sibling entry conditions into the same closure code. */
  {
    hb_codepoint_t text_from_data[16];
    uint8_t flags = 0;
    const size_t need = sizeof (text_from_data) + 1;
    if (size > need)
    {
      memcpy (text_from_data, data + size - sizeof (text_from_data),
              sizeof (text_from_data));
      flags = data[size - need];

      bool drop_hints  = flags & (1 << 0);
      bool drop_layout = flags & (1 << 1);
      bool retain_gids = flags & (1 << 2);

      unsigned text_len = sizeof (text_from_data) / sizeof (text_from_data[0]);
      try_subset (face, text_from_data, text_len,
                  drop_hints, drop_layout, retain_gids);

      /* Also force a layout-kept pass regardless of flags, to maximize the
       * chance of entering the GSUB context closure. */
      try_subset (face, text_from_data, text_len,
                  drop_hints, false, retain_gids);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}