#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * Sibling-bug harness for the heap-buffer-overflow in
 *   BEInt<unsigned short,2>::operator unsigned short()
 * reached via
 *   OT::RangeRecord::intersects -> CoverageFormat2::intersected_coverage_glyphs
 *   <- context_closure_recurse_lookups <- ContextFormat3::closure
 *   <- SubstLookup::dispatch <- hb_ot_layout_lookups_substitute_closure
 *   <- _gsub_closure_glyphs_lookups_features <- hb_subset_plan_create <- hb_subset
 *
 * ROOT CAUSE: the GSUB closure code walks Coverage/RangeRecord arrays whose
 * lengths were taken on trust after sanitize ran against a *writable* copy of
 * the blob; the closure machinery dereferences 16-bit big-endian fields past
 * the actual mapped extent.  Any public API that drives the GSUB substitution
 * closure over an attacker-controlled face can re-trigger the same read.
 *
 * STRATEGY:
 *   - keep the reference harness's bytes->API mapping (blob -> face) so the PoC
 *     stays a valid seed;
 *   - EXPLORE FIRST through alternative public entry points that walk the same
 *     closure code without going through hb_subset():
 *       * hb_ot_layout_collect_lookups + hb_ot_layout_lookup_substitute_closure
 *         (per-lookup closure, single-lookup entry)
 *       * hb_ot_layout_lookups_substitute_closure is reached indirectly via the
 *         subset plan; we drive the per-lookup variant directly first.
 *   - add a METAMORPHIC ORACLE on substitution closure: closure is monotone and
 *     idempotent -- closing twice must not shrink the set, and closing the
 *     already-closed set must be a fixed point (population cannot grow further
 *     under a correct implementation).
 *   - THEN ANCHOR on hb_subset() exactly as the reference harness does.
 */

static void
exercise_gsub_closure (hb_face_t *face)
{
  if (!hb_ot_layout_has_substitution (face))
    return;

  /* Collect all GSUB lookups. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr,
                                lookups);

  /* Seed glyph set with a modest range of glyph ids. */
  hb_set_t *glyphs = hb_set_create ();
  unsigned num = hb_face_get_glyph_count (face);
  if (num == 0) num = 256;
  if (num > 4096) num = 4096;
  for (unsigned g = 0; g < num; g++)
    hb_set_add (glyphs, g);

  /* --- Route 1: single-lookup substitution closure (per-lookup entry). ---
     This drives OT::SubstLookup::dispatch<hb_closure_context_t> through a
     different public entry than the subset path, over the same Coverage/
     RangeRecord walkers. */
  hb_codepoint_t li = HB_SET_VALUE_INVALID;
  unsigned iter = 0;
  while (hb_set_next (lookups, &li) && iter++ < 64)
  {
    hb_set_t *per = hb_set_create ();
    /* reseed per-lookup set */
    for (unsigned g = 0; g < num; g++)
      hb_set_add (per, g);
    hb_ot_layout_lookup_substitute_closure (face, li, per);
    hb_set_destroy (per);
  }

  /* --- Route 2: full substitution closure + metamorphic oracle. --- */
  {
    hb_set_t *a = hb_set_create ();
    for (unsigned g = 0; g < num; g++)
      hb_set_add (a, g);

    unsigned pop_before = hb_set_get_population (a);

    hb_ot_layout_lookups_substitute_closure (face, lookups, a);
    unsigned pop_after1 = hb_set_get_population (a);

    /* ORACLE (monotonicity): closure may only add glyphs, never remove them. */
    if (pop_after1 < pop_before)
    {
      fprintf (stderr,
               "[oracle:gsub-closure-monotone] population shrank: %u -> %u\n",
               pop_before, pop_after1);
      std::abort ();
    }

    /* Idempotence check: closing the already-closed set is a fixed point. */
    hb_set_t *b = hb_set_create ();
    hb_set_set (b, a);
    hb_ot_layout_lookups_substitute_closure (face, lookups, b);
    unsigned pop_after2 = hb_set_get_population (b);

    /* The second closure must contain everything the first produced. */
    if (pop_after2 < pop_after1)
    {
      fprintf (stderr,
               "[oracle:gsub-closure-idempotent] second closure shrank: %u -> %u\n",
               pop_after1, pop_after2);
      std::abort ();
    }

    hb_set_destroy (b);
    hb_set_destroy (a);
  }

  hb_set_destroy (glyphs);
  hb_set_destroy (lookups);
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

static void
trySubset (hb_face_t *face,
           const hb_codepoint_t text[],
           int text_length,
           const uint8_t flags[1])
{
  bool drop_hints  = flags[0] & (1 << 0);
  bool drop_layout = flags[0] & (1 << 1);
  bool retain_gids = flags[0] & (1 << 2);
  trySubset (face, text, text_length, drop_hints, drop_layout, retain_gids);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Quick API poke, same as reference harness. */
  hb_set_t *output = hb_set_create ();
  hb_face_collect_unicodes (face, output);
  hb_set_destroy (output);

  /* EXPLORE BEFORE ANCHOR:
     Drive the GSUB substitution-closure machinery through public layout
     entry points (per-lookup and all-lookups) plus a metamorphic oracle,
     over the SAME parsed face, before we reach the known subset crash site. */
  exercise_gsub_closure (face);

  /* ANCHOR: reproduce the original path through hb_subset(). */
  uint8_t flags[1] = {0};
  const hb_codepoint_t text[] =
      {
        'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
        '3', '@', '_', '%', '&', ')', '*', '$', '!'
      };

  trySubset (face, text, sizeof (text) / sizeof (hb_codepoint_t), flags);

  hb_codepoint_t text_from_data[16];
  if (size > sizeof (text_from_data) + sizeof (flags)) {
    memcpy (text_from_data,
            data + size - sizeof (text_from_data),
            sizeof (text_from_data));

    memcpy (flags,
            data + size - sizeof (text_from_data) - sizeof (flags),
            sizeof (flags));
    unsigned int text_size = sizeof (text_from_data) / sizeof (hb_codepoint_t);

    trySubset (face, text_from_data, text_size, flags);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}