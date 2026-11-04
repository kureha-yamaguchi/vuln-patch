#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

#include <cstdint>
#include <cstddef>

/* Declared in hb-ot-layout.h (public). Reaches the GSUB closure machinery
 * (context_closure_lookup -> context_intersects -> intersected_coverage_glyphs)
 * WITHOUT entering hb_subset_plan_create's GPOS prune_langsys stage, which
 * carries an unrelated SEGV. */
extern "C" void
hb_ot_layout_collect_lookups (hb_face_t *face,
			      hb_tag_t table_tag,
			      const hb_tag_t *scripts,
			      const hb_tag_t *languages,
			      const hb_tag_t *features,
			      hb_set_t *lookup_indexes /* OUT */);

extern "C" void
hb_ot_layout_lookups_substitute_closure (hb_face_t      *face,
					 const hb_set_t *lookups,
					 hb_set_t       *glyphs /* OUT */);

extern "C" void
hb_ot_layout_lookup_substitute_closure (hb_face_t *face,
					unsigned int lookup_index,
					hb_set_t *glyphs /* OUT */);

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* see src/failing-alloc.c — keep the reference harness's allocation policy
   * so the sanitized-blob allocation behaves the same as under the PoC. */
  alloc_state = size;

  if (size < 8) return 0;

  /* Use the fuzz bytes verbatim as the font blob — identical bytes-to-API
   * mapping as the reference harness so the recorded PoC remains a valid
   * seed (it already carries a GSUB table with a ContextFormat3 subtable).
   * We diverge by driving the GSUB *closure* entry points directly rather
   * than through hb_subset(). */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  if (!blob) return 0;

  hb_face_t *face = hb_face_create (blob, 0);

  /* NEW ROUTE: collect GSUB lookups then run substitute-closure directly.
   *
   * This reaches OT::context_closure_lookup / OT::context_intersects, which
   * walk the ContextFormat3 Coverage offset array and drive
   * intersected_coverage_glyphs over RangeRecord arrays — the H7 site —
   * via hb_ot_layout_lookups_substitute_closure, a public entry point that
   * no accepted harness drives. We deliberately do NOT call hb_subset()
   * here, so we never enter hb_subset_plan_create's GPOS prune_langsys
   * stage (the unrelated SEGV path). */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_set_t *glyphs  = hb_set_create ();

    if (lookups && glyphs)
    {
      /* Seed the closure with a spread of glyph ids carved from the fuzz
       * bytes, so the Coverage/RangeRecord intersection actually has
       * glyphs to test (an empty set short-circuits context_intersects). */
      unsigned n = (unsigned) (data[0]) | ((unsigned) data[1] << 8);
      n &= 0x3f; /* keep small; we only need a non-empty varied set */
      for (unsigned i = 0; i <= n && (size_t) (2 + i) < size; i++)
      {
	unsigned g = (unsigned) data[2 + i];
	hb_set_add (glyphs, g);
      }
      /* Always include a couple of low gids typical of the PoC. */
      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, 1);

      /* Collect every GSUB lookup, then run the full-lookup-set closure. */
      hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				    nullptr, nullptr, nullptr,
				    lookups);

      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

      /* Also drive the per-lookup entry point for a few explicit indices
       * carved from the fuzz bytes — a different route into the same
       * closure machinery (OT::closure / dispatch chain), letting the
       * fuzzer steer which lookup subtable is walked. */
      unsigned li0 = (unsigned) (data[2] | ((unsigned) data[3] << 8));
      unsigned li1 = (unsigned) (data[4] | ((unsigned) data[5] << 8));
      unsigned li2 = (unsigned) (data[6] | ((unsigned) data[7] << 8));

      hb_set_t *g2 = hb_set_create ();
      if (g2)
      {
	hb_set_add (g2, 0);
	hb_set_add (g2, 1);
	hb_set_add (g2, (unsigned) data[0]);
	hb_ot_layout_lookup_substitute_closure (face, li0 & 0xffff, g2);
	hb_ot_layout_lookup_substitute_closure (face, li1 & 0xffff, g2);
	hb_ot_layout_lookup_substitute_closure (face, li2 & 0xffff, g2);
	hb_set_destroy (g2);
      }

      /* Re-entrant use: run the closure again on the now-expanded set to
       * exercise repeated traversal of the same (possibly under-bounded)
       * Coverage/RangeRecord arrays. */
      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    }

    hb_set_destroy (lookups);
    hb_set_destroy (glyphs);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}