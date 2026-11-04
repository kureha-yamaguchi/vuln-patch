#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* hb_ot_shape_glyphs_closure is public in hb-ot-shape.h (experimental API). */
extern "C" void
hb_ot_shape_glyphs_closure (hb_font_t *font,
                            hb_buffer_t *buffer,
                            const hb_feature_t *features,
                            unsigned int num_features,
                            hb_set_t *glyphs);

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Keep the reference harness's bytes->API mapping: the raw bytes ARE the
   * font blob. This preserves the recorded PoC as a valid seed. */
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: shaping closure path into GSUB context closure. ----
   * hb_ot_shape_glyphs_closure drives hb_ot_layout_lookups_substitute_closure
   * over the same GSUB subtables, reaching context_closure_lookup /
   * context_intersects over the same Coverage/RangeRecord arrays, but through
   * a public entry point no accepted harness touches. */

  hb_font_t *font = hb_font_create (face);

  /* Derive the set of glyphs we seed the closure with directly from the fuzz
   * bytes, so the fuzzer controls which glyphs enter the context intersection
   * (and thus which Coverage offsets context_intersects dereferences). */
  hb_buffer_t *buffer = hb_buffer_create ();

  /* Carve a handful of codepoints from the tail of the input. These become
   * the buffer content whose glyph closure walks the GSUB context subtables. */
  {
    unsigned n = 0;
    hb_buffer_pre_allocate (buffer, 32);
    /* Feed codepoints taken from the fuzz bytes (little chunks). */
    const uint8_t *p = data;
    size_t avail = size;
    /* Use the first bytes as codepoints; keep it small for speed. */
    for (size_t i = 0; i + 2 <= avail && n < 32; i += 2)
    {
      hb_codepoint_t cp = (hb_codepoint_t) (p[i] | (p[i + 1] << 8));
      if (cp == 0) cp = 'A' + (p[i] & 0x1f);
      hb_buffer_add (buffer, cp, n);
      n++;
    }
    if (n == 0)
    {
      static const hb_codepoint_t fallback[] =
        { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z' };
      for (unsigned i = 0; i < sizeof (fallback) / sizeof (fallback[0]); i++)
        hb_buffer_add (buffer, fallback[i], i);
    }
  }

  hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
  hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
  hb_buffer_guess_segment_properties (buffer);

  hb_set_t *closed = hb_set_create ();

  /* Optionally drive specific GSUB features so different feature->lookup
   * selections exercise different context subtables. Carve a feature tag
   * and value from the head bytes. */
  hb_feature_t feats[2];
  unsigned num_feats = 0;
  if (size >= 12)
  {
    hb_feature_t f;
    f.tag = HB_TAG (data[0] ? data[0] : 'l',
                    data[1] ? data[1] : 'i',
                    data[2] ? data[2] : 'g',
                    data[3] ? data[3] : 'a');
    f.value = data[4] & 1;
    f.start = HB_FEATURE_GLOBAL_START;
    f.end   = HB_FEATURE_GLOBAL_END;
    feats[num_feats++] = f;
  }

  /* The real work: drive GSUB closure through the shaping entry point. */
  hb_ot_shape_glyphs_closure (font, buffer,
                              num_feats ? feats : nullptr, num_feats,
                              closed);

  hb_set_destroy (closed);
  hb_buffer_destroy (buffer);
  hb_font_destroy (font);

  /* ---- ANCHOR: also reproduce the subset closure path so the recorded PoC
   * still reaches context_closure_lookup even if the shaping entry is gated.
   * This is the same mapping as the reference harness. ---- */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);

      /* Keep GSUB/GPOS/GDEF so the closure actually runs. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);

      /* Seed the unicode set from fuzz bytes so GSUB closure sees controlled
       * glyphs (these select which Coverage offsets get walked). */
      for (size_t i = 0; i + 2 <= size && i < 64; i += 2)
      {
        hb_codepoint_t cp = (hb_codepoint_t) (data[i] | (data[i + 1] << 8));
        if (cp) hb_set_add (codepoints, cp);
      }
      hb_set_add (codepoints, 'A');
      hb_set_add (codepoints, 'B');
      hb_set_add (codepoints, 'C');

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}