#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* failing-alloc.c state knob, as in the reference harness */
extern "C" {
  extern unsigned int alloc_state;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Keep the reference harness's bytes-to-API mapping for the main input:
   * the whole buffer is the font face. The recorded PoC is a full sfnt with
   * a GSUB table, so pass (data,size) straight to hb_blob_create/hb_face_create. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a few controlling glyph ids from the tail of the input so the
   * fuzzer owns the "parent active glyphs" that OT::closure (SingleSubst)
   * will iterate / map through this+coverage. Giving it the full 32-bit
   * range (masked to plausible codepoints) means a truncated/malformed
   * CoverageFormat2 RangeRecord read in OT::intersects / OT::closure is
   * driven with attacker-controlled glyph membership. */
  hb_set_t *glyphs = hb_set_create ();

  /* Always seed .notdef and a couple of low glyphs so closure has work. */
  hb_set_add (glyphs, 0);
  hb_set_add (glyphs, 1);

  if (size >= 8)
  {
    /* Pull up to 16 glyph ids from the input tail. */
    const uint8_t *p = data + (size - (size % 2));
    /* Walk backwards in 2-byte steps, bounded. */
    unsigned taken = 0;
    size_t off = size;
    while (off >= 2 && taken < 16)
    {
      off -= 2;
      unsigned gid = (unsigned) data[off] | ((unsigned) data[off + 1] << 8);
      /* Do NOT clamp to a "safe" value — feed the raw 16-bit glyph id. */
      hb_set_add (glyphs, gid);
      taken++;
    }
    (void) p;
  }

  /* NEW ROUTE: collect GSUB lookups then drive the *per-lookup* substitute
   * closure entry point (hb_ot_layout_lookup_substitute_closure) once for
   * each individual lookup index, seeded with the fuzzer-controlled glyph
   * set. This exercises OT::SubstLookup::dispatch -> SingleSubst/Context
   * OT::closure and the Coverage intersection helpers directly, before any
   * subset machinery, so on a fixed build the whole thing still runs and
   * the fuzzer can explore from here. */
  {
    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face,
				  HB_OT_TAG_GSUB,
				  nullptr,
				  nullptr,
				  nullptr,
				  lookup_indices);

    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookup_indices, &lookup_index))
    {
      /* Fresh working set per lookup so each closure sees the carved glyphs
       * as parent-active glyphs (the SingleSubst OT::closure filters the
       * coverage against exactly this set). */
      hb_set_t *work = hb_set_create ();
      hb_set_union (work, glyphs);

      /* Public per-lookup closure entry: SubstLookup::closure ->
       * dispatch -> OT::closure (hb-ot-layout-gsub-table.hh:52). This drives
       * the + hb_iter(this+coverage) chain over a possibly-truncated
       * Coverage/RangeRecord array. */
      hb_ot_layout_lookup_substitute_closure (face, (unsigned) lookup_index, work);

      hb_set_destroy (work);
    }

    hb_set_destroy (lookup_indices);
  }

  /* Also drive the whole-set per-lookup closure once more with a set seeded
   * from a different slice of the input, to vary which coverage ranges get
   * touched (the first-byte-derived index selects a starting lookup range). */
  if (size >= 4)
  {
    unsigned start = ((unsigned) data[0] | ((unsigned) data[1] << 8));
    hb_set_t *work = hb_set_create ();
    hb_set_union (work, glyphs);
    /* Add one more glyph derived from the head bytes, unclamped. */
    hb_set_add (work, (hb_codepoint_t) (((unsigned) data[2] | ((unsigned) data[3] << 8))));

    /* Try a small window of lookup indices around 'start' — most will be
     * no-ops, but any valid GSUB SingleSubst lookup drives OT::closure. */
    for (unsigned i = 0; i < 8; i++)
      hb_ot_layout_lookup_substitute_closure (face, (start + i) & 0xFFFFu, work);

    hb_set_destroy (work);
  }

  hb_set_destroy (glyphs);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}