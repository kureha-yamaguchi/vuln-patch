#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb.h"
#include "hb-ot.h"
#include "hb-subset.h"

/* Declared in src/failing-alloc.c, used by the project's own fuzzers to make
   allocations fail deterministically based on input size. */
extern "C" int alloc_state;

/*
 * ROOT CAUSE being probed:
 *   RangeRecord::intersects() / CoverageFormat2::intersected_coverage_glyphs()
 *   read a BEInt<unsigned short,2> out of a GSUB subtable that passed
 *   sanitization but whose offsets, during the *closure* walk, point past the
 *   validated region. The GSUB closure machinery (hb_ot_layout_lookups_substitute_closure,
 *   context_closure_recurse_lookups, ContextFormat3::closure) dereferences
 *   coverage/range tables without the bound checks sanitize would have applied,
 *   because the closure path re-reads data under different assumptions.
 *
 * The reference subset fuzzer reaches this through hb_subset() ->
 * hb_subset_plan_create -> _gsub_closure_glyphs_lookups_features ->
 * hb_ot_layout_lookups_substitute_closure.
 *
 * SIBLING EXPLORATION:
 *   The SAME closure code is reachable through *other* public entry points that
 *   earlier harnesses in this set did NOT drive:
 *     - hb_ot_layout_lookup_substitute_closure  (per-lookup, not whole-table)
 *     - hb_ot_layout_lookups_substitute_closure via a hand-built lookup set
 *     - hb_ot_shape_glyphs_closure (closure via shaping, different seeding)
 *   Each seeds the closure with a different initial glyph/lookup set, exercising
 *   context_closure_recurse_lookups along input-array branches the subset path
 *   (which seeds a broad glyphset) may skip.
 *
 * We KEEP the reference harness's bytes->API mapping (the font blob is
 * (data,size) verbatim, READONLY) so the recorded PoC remains a valid seed,
 * then diverge into these alternative closure entry points.
 */

static void exercise_lookup_closure (hb_face_t *face)
{
  /* Enumerate GSUB lookups and drive the closure of each one individually.
     This routes into OT::SubstLookup::dispatch<hb_closure_context_t> ->
     ContextFormat3::closure -> context_closure_lookup ->
     context_closure_recurse_lookups -> intersected_coverage_glyphs,
     the exact crash stack, but via hb_ot_layout_lookup_substitute_closure
     (a public entry the subset path does not call directly). */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr, lookups);

  /* Per-lookup closure, seeded with a handful of low glyph ids. */
  hb_codepoint_t lk = HB_SET_VALUE_INVALID;
  while (hb_set_next (lookups, &lk))
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);
    hb_set_add (glyphs, 2);
    hb_set_add (glyphs, 3);
    hb_ot_layout_lookup_substitute_closure (face, lk, glyphs);
    hb_set_destroy (glyphs);

    if (hb_set_get_population (lookups) == 0) break; /* defensive */
  }

  /* Whole-set closure in one shot (different seeding than the subset path). */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 32; g++)
      hb_set_add (glyphs, g);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    /* ORACLE: closure is monotone-additive. The substitute closure may only
       ADD glyphs to the set; it must never remove the glyphs we seeded. If a
       seeded glyph vanished, the closure corrupted the set (a symptom a fix
       that merely suppressed the OOB read could still leave). */
    for (hb_codepoint_t g = 0; g < 32; g++)
    {
      if (!hb_set_has (glyphs, g))
      {
        fprintf (stderr,
                 "[oracle:closure_monotonic] seeded glyph %u disappeared "
                 "from substitute-closure output\n", g);
        std::abort ();
      }
    }
    hb_set_destroy (glyphs);
  }

  /* NULL lookup set => closure over ALL GSUB lookups (the other branch inside
     hb_ot_layout_lookups_substitute_closure). */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 8; g++)
      hb_set_add (glyphs, g);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (lookups);
}

static void exercise_shape_closure (hb_face_t *face)
{
  /* hb_ot_shape_glyphs_closure drives GSUB closure through the shaper rather
     than the subsetter: a distinct call path into the same closure code. */
  hb_font_t *font = hb_font_create (face);
  if (!font) return;

  hb_buffer_t *buffer = hb_buffer_create ();
  if (hb_buffer_allocation_successful (buffer))
  {
    static const uint32_t text[] = { 'A', 'B', 'C', 'D', 'E', 'f', 'i', 'l' };
    for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
      hb_buffer_add (buffer, text[i], i);
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    hb_set_t *glyphs = hb_set_create ();
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);
  }
  hb_buffer_destroy (buffer);
  hb_font_destroy (font);
}

static void try_subset_variant (hb_face_t *face, bool retain_gids,
                                bool drop_hints, const uint8_t *data, size_t size)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  /* Keep GSUB/GPOS/GDEF so the layout-closure path runs. */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);

  /* Seed unicode set from the tail of the input so mutations vary which glyphs
     seed the closure, broadening the recurse_lookups input-array coverage. */
  static const hb_codepoint_t base[] =
    { 'A','B','C','D','E','X','Y','Z','1','2','3','@','_','%','&',')','*','$','!' };
  for (unsigned i = 0; i < sizeof (base) / sizeof (base[0]); i++)
    hb_set_add (codepoints, base[i]);

  if (size >= 4)
  {
    unsigned n = (data[0] & 0x1f) + 1;
    for (unsigned i = 0; i < n && (4u + i * 2 + 1) < size; i++)
    {
      hb_codepoint_t cp = (hb_codepoint_t) data[4 + i * 2] |
                          ((hb_codepoint_t) data[4 + i * 2 + 1] << 8);
      hb_set_add (codepoints, cp);
    }
  }

  hb_face_t *result = hb_subset (face, input);
  if (result)
  {
    hb_blob_t *blob = hb_face_reference_blob (result);
    unsigned int length = 0;
    const char *d = hb_blob_get_data (blob, &length);
    unsigned acc = 0;
    for (unsigned i = 0; i < length; i++)
      if (d[i]) acc++;
    (void) acc;
    hb_blob_destroy (blob);
    hb_face_destroy (result);
  }

  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = (int) size; /* see src/failing-alloc.c */

  /* ANCHOR: identical bytes->blob->face construction as the reference harness,
     so the recorded PoC remains a valid seed for this harness. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Quick API poke (as the reference does). */
  {
    hb_set_t *output = hb_set_create ();
    hb_face_collect_unicodes (face, output);
    hb_set_destroy (output);
  }

  /* DIVERGE: drive the GSUB substitute-closure through alternative public
     entry points the subset path does not call directly. These reach the same
     context_closure_recurse_lookups / intersected_coverage_glyphs /
     RangeRecord::intersects code with different seeding. */
  exercise_lookup_closure (face);
  exercise_shape_closure (face);

  /* ANCHOR tail: also run the subset path (the original route), with a couple
     of flag variants so the plan-create -> closure path is covered too. */
  try_subset_variant (face, /*retain_gids=*/false, /*drop_hints=*/false, data, size);
  try_subset_variant (face, /*retain_gids=*/true,  /*drop_hints=*/true,  data, size);

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}