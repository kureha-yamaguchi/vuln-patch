#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* H2: OT::SingleSubstFormat::closure coverage iteration.
 *
 * Root cause: the GSUB closure path reads coverage RangeRecord / glyphArray
 * BEInt<unsigned short> fields trusting the table-declared count without
 * re-validating against the sanitized blob extent.  A truncated / lie-counted
 * coverage lets a 2-byte big-endian read run past the heap buffer.
 *
 * The recorded PoC reaches this region through hb_subset -> subset planner ->
 * _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure.
 *
 * This harness anchors on the same (data,size)->hb_face_create mapping as the
 * reference target, then diverges into the SingleSubst closure site directly
 * through the public closure APIs:
 *   - hb_ot_layout_lookups_substitute_closure (all lookups)
 *   - hb_ot_layout_lookup_substitute_closure  (per-lookup, carved index)
 * driving gsub.get_lookup(i).closure() over malformed coverage tables.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Seed glyph set carved from the fuzz bytes so libFuzzer controls which
   * glyphs are "active" during the coverage filter in SingleSubst::closure. */
  hb_set_t *seed = hb_set_create ();
  hb_set_add (seed, 0); /* notdef, as the subset planner does */

  /* Pull up to 16 codepoints from the tail of the input (same spirit as the
   * reference harness's text_from_data), used as active glyph seeds. */
  if (size >= 4)
  {
    unsigned n = (data[0] % 32u) + 1u;
    for (unsigned i = 0; i < n; i++)
    {
      size_t off = 1 + (size_t) i * 2;
      if (off + 1 >= size) break;
      hb_codepoint_t g = (hb_codepoint_t) ((data[off] << 8) | data[off + 1]);
      hb_set_add (seed, g);
    }
  }

  /* Route A: close over ALL GSUB lookups.  This walks every lookup's
   * subtables, including SingleSubstFormat coverage iteration, over the
   * potentially malformed coverage of the fuzzed GSUB table. */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route B: close over a SPECIFIC, fuzz-carved lookup index via the
   * per-lookup public entry point.  The lookup index is given the whole
   * byte range (not clamped) so mutations can select any lookup, including
   * ones whose coverage count lies about the blob extent. */
  if (size >= 2)
  {
    unsigned lookup_index = (unsigned) ((data[size - 1] << 8) | data[size - 2]);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Route C: drive the collected-lookups set through the substitute closure,
   * mirroring the subset planner's _gsub_closure_glyphs_lookups_features. */
  {
    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookup_indices);
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookup_indices);
  }

  hb_set_destroy (seed);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}