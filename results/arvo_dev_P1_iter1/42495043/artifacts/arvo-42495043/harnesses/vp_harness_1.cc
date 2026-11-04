#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* failing-alloc.c state */
extern "C" {
  extern int alloc_state;
}

/*
 * Root cause under analysis:
 *   OT::RangeRecord::intersects() / CoverageFormat2::intersected_coverage_glyphs()
 *   read a BEInt<unsigned short,2> out of bounds while walking GSUB Context
 *   closure during subsetting.  The crash path is:
 *
 *     hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain
 *       -> _gsub_closure_glyphs_lookups_features
 *       -> hb_ot_layout_lookups_substitute_closure
 *       -> ContextFormat3::closure -> context_closure_lookup
 *       -> context_closure_recurse_lookups -> intersected_coverage_glyphs
 *       -> RangeRecord::intersects -> OOB read of a RangeRecord field.
 *
 * The underlying assumption violated is that the Coverage/ContextFormat3
 * sub-tables sanitized by the GSUB accelerator are internally consistent
 * enough that walking their RangeRecord/glyph arrays during closure stays
 * in bounds.  A sibling bug is any OTHER way of driving the GSUB closure
 * machinery over a malformed Coverage/Context table so it reads past the
 * sanitized blob.
 *
 * This harness anchors on the exact bytes-to-API mapping of the reference
 * subset fuzzer (so the recorded PoC remains a valid seed), then diverges:
 * it drives the same parsed face through the *direct* layout-closure public
 * API (hb_ot_layout_lookups_substitute_closure and the per-lookup variant),
 * and through subset runs with differing layout-table retention, to reach
 * the same closure code along paths the reference harness does not take.
 */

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
    const char *bdata = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (bdata[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (blob);
  }
  hb_face_destroy (result);

  hb_subset_input_destroy (input);
}

/* Drive the GSUB substitution-closure machinery directly through the public
 * layout API.  This is the shortest public route into ContextFormat3::closure
 * -> context_closure_lookup -> intersected_coverage_glyphs, bypassing the
 * subset-plan wrapping that the reference harness always goes through. */
static void
tryLayoutClosure (hb_face_t *face, const hb_codepoint_t seed[], int seed_len)
{
  /* Seed glyph set used as the closure's working set. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  for (int i = 0; i < seed_len; i++)
    hb_set_add (glyphs, seed[i]);

  /* Collect every GSUB lookup declared by the face. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				nullptr, nullptr, nullptr,
				lookups);

  /* Path A: close over ALL collected lookups at once.  This is the same
   * call _gsub_closure_glyphs_lookups_features makes, but reached without
   * going through hb_subset / plan allocation. */
  {
    hb_set_t *g = hb_set_create ();
    hb_set_set (g, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, g);
    hb_set_destroy (g);
  }

  /* Path B: close over lookups one at a time via the per-lookup entry
   * point (hb_ot_layout_lookup_substitute_closure).  Each lookup is driven
   * independently, exercising the recursion-dedup state afresh and reaching
   * closure() for each sub-table in isolation. */
  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
  {
    hb_set_t *g = hb_set_create ();
    hb_set_set (g, glyphs);
    hb_ot_layout_lookup_substitute_closure (face, li, g);
    hb_set_destroy (g);
  }

  /* Path C: close over the WHOLE table (lookups == nullptr), which walks
   * get_lookup_count()/get_lookup(i) directly instead of iterating a set. */
  {
    hb_set_t *g = hb_set_create ();
    hb_set_set (g, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, g);
    hb_set_destroy (g);
  }

  /* Path D (metamorphic-ish): substitute-closure is monotone — the result
   * set must contain its input seed.  A correct implementation never drops
   * glyphs it was handed.  Guard: only meaningful when the closure ran. */
  {
    hb_set_t *g = hb_set_create ();
    hb_set_set (g, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, g);
    for (hb_codepoint_t gi = HB_SET_VALUE_INVALID; hb_set_next (glyphs, &gi);)
      if (!hb_set_has (g, gi))
        __builtin_trap (); /* closure dropped an input glyph */
    hb_set_destroy (g);
  }

  hb_set_destroy (lookups);
  hb_set_destroy (glyphs);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Anchor: identical byte->blob->face construction to the reference target,
   * so the recorded PoC remains a valid seed. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Quick API smoke, same as reference. */
  {
    hb_set_t *output = hb_set_create ();
    hb_face_collect_unicodes (face, output);
    hb_set_destroy (output);
  }

  /* Build a glyph seed set.  Prefer glyphs derived from the fuzzed bytes so
   * mutations steer which glyphs enter the closure, but always keep a few
   * fixed seeds so basic coverage/context ranges get touched. */
  hb_codepoint_t seed[32];
  int seed_len = 0;
  seed[seed_len++] = 0;
  seed[seed_len++] = 1;
  seed[seed_len++] = 2;
  seed[seed_len++] = 3;

  /* Carve additional glyph ids from the trailing bytes. */
  for (size_t off = 0;
       off + 2 <= size && seed_len < (int) (sizeof (seed) / sizeof (seed[0]));
       off += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) (data[off] | (data[off + 1] << 8));
    seed[seed_len++] = g;
  }

  /* DIVERGENT PATH: drive GSUB substitution closure directly. */
  tryLayoutClosure (face, seed, seed_len);

  /* ANCHOR PATH: the reference harness's subset run, preserved so the PoC
   * still reaches the original crash site via hb_subset.  We vary the flags
   * so each of layout-retain/drop and retain-gids combinations is exercised,
   * widening the set of plan-driven closure invocations. */
  {
    hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
    int text_len = sizeof (text) / sizeof (text[0]);

    /* Retain layout tables -> drives GSUB closure through the subset plan. */
    trySubset (face, text, text_len,
	       /*drop_hints*/ false, /*drop_layout*/ false, /*retain_gids*/ false);
    trySubset (face, text, text_len,
	       /*drop_hints*/ true,  /*drop_layout*/ false, /*retain_gids*/ true);
  }

  /* Reference-style data-derived subset with a flags byte, to keep the exact
   * seed mapping that shaped the recorded PoC. */
  {
    hb_codepoint_t text_from_data[16];
    uint8_t flags[1] = {0};
    if (size > sizeof (text_from_data) + sizeof (flags))
    {
      memcpy (text_from_data,
	      data + size - sizeof (text_from_data),
	      sizeof (text_from_data));
      memcpy (flags,
	      data + size - sizeof (text_from_data) - sizeof (flags),
	      sizeof (flags));

      bool drop_hints  = flags[0] & (1 << 0);
      bool drop_layout = flags[0] & (1 << 1);
      bool retain_gids = flags[0] & (1 << 2);

      /* Force layout retention sometimes regardless of flag so the GSUB
       * closure path is reached more often from data-derived seeds. */
      trySubset (face, text_from_data,
		 sizeof (text_from_data) / sizeof (text_from_data[0]),
		 drop_hints, drop_layout, retain_gids);
      trySubset (face, text_from_data,
		 sizeof (text_from_data) / sizeof (text_from_data[0]),
		 drop_hints, /*drop_layout*/ false, retain_gids);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}