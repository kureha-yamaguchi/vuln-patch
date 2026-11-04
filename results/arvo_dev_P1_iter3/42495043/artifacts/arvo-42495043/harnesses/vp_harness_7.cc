#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive OT::closure (SingleSubstFormat coverage iteration) through the
 * public substitute-closure API, so gsub.get_lookup(i).closure() walks a
 * SingleSubst subtable with a malformed coverage. Root cause: coverage
 * RangeRecord/glyphArray count trusted without re-validation against blob.
 *
 * The main input (data,size) is fed to hb_face_create verbatim, exactly as the
 * reference harness does, so the recorded PoC remains a valid seed.
 */

static void
fill_set_from_bytes (hb_set_t *s, const uint8_t *p, size_t n)
{
  /* seed a handful of glyph ids carved from the fuzz bytes; leave the range
   * wide open so mutations can drive coverage iteration into malformed data. */
  for (size_t i = 0; i + 1 < n && i < 64; i += 2)
  {
    hb_codepoint_t g = (hb_codepoint_t) (p[i] | (p[i + 1] << 8));
    hb_set_add (s, g);
  }
  /* always include notdef and a few low glyphs */
  hb_set_add (s, 0);
  hb_set_add (s, 1);
  hb_set_add (s, 2);
  hb_set_add (s, 3);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Route A: whole-GSUB substitute closure ------------------------ */
  {
    hb_set_t *glyphs = hb_set_create ();
    fill_set_from_bytes (glyphs, data, size);

    /* lookups == nullptr -> iterate every lookup in GSUB, walking each
     * SingleSubst / Context subtable's coverage. */
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

    hb_set_destroy (glyphs);
  }

  /* ---- Route B: per-lookup substitute closure ------------------------ */
  {
    /* Collect the GSUB lookup indices and drive each one individually. This
     * exercises hb_ot_layout_lookup_substitute_closure -> OT::closure directly
     * for SingleSubst coverage iteration. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &li) && guard++ < 4096)
    {
      hb_set_t *glyphs = hb_set_create ();
      fill_set_from_bytes (glyphs, data, size);

      hb_ot_layout_lookup_substitute_closure (face, (unsigned) li, glyphs);

      hb_set_destroy (glyphs);
    }

    hb_set_destroy (lookups);
  }

  /* ---- Route C: explicit lookup-index set closure -------------------- */
  {
    /* Carve a lookup index from the fuzz bytes and feed it as an explicit set
     * to the substitute closure, so file-controlled indices drive which
     * lookup's coverage gets walked. */
    if (size >= 2)
    {
      unsigned idx = (unsigned) (data[0] | (data[1] << 8));

      hb_set_t *lookups = hb_set_create ();
      hb_set_add (lookups, idx);

      hb_set_t *glyphs = hb_set_create ();
      fill_set_from_bytes (glyphs, data, size);

      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

      hb_set_destroy (glyphs);
      hb_set_destroy (lookups);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}