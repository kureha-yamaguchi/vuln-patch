#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Collect all GSUB lookup indices via the public collect API. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
                                HB_OT_TAG_GSUB,
                                nullptr,
                                nullptr,
                                nullptr,
                                lookups);

  /* Seed glyph set from carved bytes so the fuzzer controls which glyphs
     enter the closure (controlling coverage-intersection paths). */
  unsigned num_glyphs = hb_face_get_glyph_count (face);

  /* ROUTE A: drive EACH lookup individually through the per-lookup public
     entry point hb_ot_layout_lookup_substitute_closure.  This reaches
     OT::closure / context_closure_lookup on a distinct call path from the
     batch closure and from the shaping/subset entry points.  Accumulate the
     union of all single-lookup closures for a metamorphic comparison. */
  hb_set_t *union_single = hb_set_create ();

  for (hb_codepoint_t lk = HB_SET_VALUE_INVALID; hb_set_next (lookups, &lk);)
  {
    hb_set_t *glyphs = hb_set_create ();

    /* Seed from the carved bytes: pairs of big-endian uint16 glyph ids. */
    for (size_t i = 0; i + 1 < size; i += 2)
    {
      hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
      if (num_glyphs)
        g %= num_glyphs ? (num_glyphs + 1) : 1;
      hb_set_add (glyphs, g);
      if (hb_set_get_population (glyphs) > 64) break;
    }
    /* Always include notdef to mirror the real closure callers. */
    hb_set_add (glyphs, 0);

    /* Per-lookup closure: public API, single-lookup route. */
    hb_ot_layout_lookup_substitute_closure (face, lk, glyphs);

    hb_set_union (union_single, glyphs);
    hb_set_destroy (glyphs);
  }

  /* ROUTE B: the batch closure over the same lookup set, from the same
     seed, for a metamorphic comparison.  Any glyph produced by a lookup's
     per-lookup closure must also be produced by the batch closure over the
     set that includes that lookup (the batch runs to fixpoint and includes
     every single lookup), so union_single must be a SUBSET of batch. */
  hb_set_t *batch = hb_set_create ();
  for (size_t i = 0; i + 1 < size; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[i] << 8) | data[i + 1]);
    if (num_glyphs)
      g %= num_glyphs ? (num_glyphs + 1) : 1;
    hb_set_add (batch, g);
    if (hb_set_get_population (batch) > 64) break;
  }
  hb_set_add (batch, 0);

  hb_ot_layout_lookups_substitute_closure (face, lookups, batch);

  /* Metamorphic oracle: union of per-lookup closures (seeded identically)
     is driven only one stage each, while batch runs to fixpoint over all
     lookups; therefore every glyph in union_single must appear in batch.
     A genuine violation signals divergent handling of the (possibly
     out-of-bounds) coverage/RangeRecord data between the two closure
     routes — a wrong-output sibling of the OOB read. */
  {
    bool bad = false;
    hb_codepoint_t g = HB_SET_VALUE_INVALID;
    while (hb_set_next (union_single, &g))
    {
      if (!hb_set_has (batch, g))
      {
        bad = true;
        break;
      }
    }
    if (bad)
    {
      fprintf (stderr,
               "[oracle:closure-union-subset] per-lookup closure produced a "
               "glyph absent from the fixpoint batch closure\n");
      abort ();
    }
  }

  hb_set_destroy (union_single);
  hb_set_destroy (batch);
  hb_set_destroy (lookups);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}