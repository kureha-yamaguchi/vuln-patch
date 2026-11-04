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

/* hb_ot_shape_glyphs_closure is a project-internal-but-exported symbol used by
 * the subsetter; declare it so we can take a NEW public-ish route into the
 * GSUB closure region (H5 -> drives the same CoverageFormat2 OOB as H3). */
extern "C" void
hb_ot_shape_glyphs_closure (hb_font_t *font,
                            hb_buffer_t *buffer,
                            const hb_feature_t *features,
                            unsigned int num_features,
                            hb_set_t *glyphs);

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* see src/failing-alloc.c; keep the PoC's bytes->alloc_state mapping so the
   * truncated-blob condition that backs the OOB RangeRecord read is preserved. */
  alloc_state = size;

  if (size < 1)
    return 0;

  /* Same bytes->API mapping as the reference harness: the whole buffer is the
   * font blob, read-only, no re-encoding. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: drive the GSUB closure through the shaping-closure
   * entry point (hb_ot_shape_glyphs_closure), which no accepted harness has
   * taken.  It internally calls hb_ot_layout_lookups_substitute_closure over
   * every GSUB lookup, exercising ContextFormat3 -> CoverageFormat2
   * intersected_coverage_glyphs with the fuzzer-owned, unvalidated Coverage
   * offset / rangeCount fields (H3 site, H5 reach-in). */
  {
    hb_font_t *font = hb_font_create (face);

    /* Build an input buffer. Seed it with glyphs/codepoints carved from the
     * fuzz bytes so mutations vary the active glyph set that closure walks. */
    hb_buffer_t *buffer = hb_buffer_create ();

    /* Derive a handful of codepoints from the input tail so the fuzzer can
     * steer which glyphs become "active" and thus which Coverage ranges are
     * intersected. Do NOT clamp them to "safe" values. */
    unsigned n = (unsigned) (size < 32 ? size : 32);
    for (unsigned i = 0; i < n; i++)
    {
      /* assemble a 32-bit-ish codepoint from pairs of bytes */
      hb_codepoint_t cp = data[i];
      if (i + 1 < size)
        cp |= ((hb_codepoint_t) data[i + 1]) << 8;
      cp &= 0x10FFFFu; /* keep it a legal Unicode scalar; still fuzzer-driven */
      hb_buffer_add (buffer, cp, i);
    }
    /* Also always add a couple of common ASCII codepoints so the buffer is
     * non-empty even when size is tiny, giving the closure something to walk. */
    hb_buffer_add (buffer, 'A', n);
    hb_buffer_add (buffer, 'B', n + 1);

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_get_default ());

    hb_set_t *glyphs = hb_set_create ();

    /* Carve an optional feature tag from the first 4 bytes so the fuzzer can
     * select which GSUB features participate in the closure. */
    hb_feature_t feat;
    unsigned num_features = 0;
    if (size >= 5 && (data[0] & 1))
    {
      memset (&feat, 0, sizeof (feat));
      feat.tag = HB_TAG (data[0] ? data[0] : 'l',
                         data[1] ? data[1] : 'i',
                         data[2] ? data[2] : 'g',
                         data[3] ? data[3] : 'a');
      feat.value = 1;
      feat.start = HB_FEATURE_GLOBAL_START;
      feat.end = HB_FEATURE_GLOBAL_END;
      num_features = 1;
    }

    hb_ot_shape_glyphs_closure (font, buffer,
                                num_features ? &feat : nullptr,
                                num_features,
                                glyphs);

    hb_set_destroy (glyphs);
    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  /* ---- Anchor: still drive the recorded PoC through the subset path so the
   * seed stays meaningful and the ContextFormat3 -> CoverageFormat2 closure is
   * reached via the subsetter too.  This runs AFTER the new route so that on a
   * fixed build the new route is fully explored first. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);

      /* Keep layout tables so GSUB closure runs. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      static const hb_codepoint_t text[] =
        {
          'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
          '3', '@', '_', '%', '&', ')', '*', '$', '!'
        };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
        hb_set_add (codepoints, text[i]);

      /* Also fold in some fuzzer-derived codepoints to vary the glyph set. */
      for (unsigned i = 0; i + 1 < size && i < 16; i += 2)
      {
        hb_codepoint_t cp = (hb_codepoint_t) data[i] |
                            (((hb_codepoint_t) data[i + 1]) << 8);
        cp &= 0x10FFFFu;
        hb_set_add (codepoints, cp);
      }

      hb_face_t *result = hb_subset (face, input);

      hb_blob_t *rblob = hb_face_reference_blob (result);
      unsigned int length = 0;
      const char *rdata = hb_blob_get_data (rblob, &length);
      unsigned int bytes_count = 0;
      for (unsigned int i = 0; i < length; ++i)
        if (rdata[i]) ++bytes_count;
      (void) bytes_count;
      hb_blob_destroy (rblob);

      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}