#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Read helpers working from the TAIL of the input so the font header
 * (and therefore the PoC's table directory) stays untouched. */
static inline uint32_t
tail_u32 (const uint8_t *data, size_t size, size_t off_from_end)
{
  if (off_from_end + 4 > size) return 0;
  const uint8_t *p = data + size - off_from_end - 4;
  return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
	 ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static void
run_shape_closure (hb_font_t *font,
		   const hb_codepoint_t *text, unsigned text_len,
		   hb_script_t script,
		   const hb_feature_t *features, unsigned num_features,
		   const hb_codepoint_t *seed_glyphs, unsigned num_seed)
{
  hb_buffer_t *buffer = hb_buffer_create ();
  hb_buffer_add_utf32 (buffer, (const uint32_t *) text, (int) text_len, 0, (int) text_len);
  if (script != HB_SCRIPT_INVALID)
    hb_buffer_set_script (buffer, script);
  hb_buffer_guess_segment_properties (buffer);

  hb_set_t *glyphs = hb_set_create ();
  for (unsigned i = 0; i < num_seed; i++)
    hb_set_add (glyphs, seed_glyphs[i]);

  /* H2: drive the GSUB closure through the shaping entry point, which
   * reaches hb_ot_layout_lookups_substitute_closure ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs over
   * the same unsanitized sub-tables that the subset path hit. */
  hb_ot_shape_glyphs_closure (font, buffer, features, num_features, glyphs);

  hb_set_destroy (glyphs);
  hb_buffer_destroy (buffer);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8) return 0;

  /* Keep the reference harness's bytes-to-API mapping for the main input:
   * the raw (data,size) become the font blob verbatim. */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);
  hb_font_t *font = hb_font_create (face);

  /* Carve controlling fields from the tail of the input so the GSUB table
   * directory (parsed from the head) is preserved as a valid seed. These
   * fields steer which glyphs/features the closure explores — giving
   * libFuzzer the full range rather than clamping to "safe" values. */
  uint32_t raw_text   = tail_u32 (data, size, 0);
  uint32_t raw_seed0  = tail_u32 (data, size, 4);
  uint32_t raw_seed1  = tail_u32 (data, size, 8);
  uint32_t raw_feat   = tail_u32 (data, size, 12);
  uint32_t raw_script = tail_u32 (data, size, 16);

  /* Text buffer: a small set of codepoints derived from the fuzz bytes. */
  hb_codepoint_t text[8];
  text[0] = 'A';
  text[1] = (hb_codepoint_t) (raw_text & 0xFFFFu);
  text[2] = (hb_codepoint_t) ((raw_text >> 16) & 0xFFFFu);
  text[3] = (hb_codepoint_t) (raw_seed0 & 0xFFFFu);
  text[4] = 'B';
  text[5] = (hb_codepoint_t) ((raw_seed0 >> 16) & 0xFFFFu);
  text[6] = (hb_codepoint_t) (raw_seed1 & 0xFFFFu);
  text[7] = (hb_codepoint_t) ((raw_seed1 >> 16) & 0xFFFFu);

  /* Seed glyph set fed to the closure OUT parameter — these flow directly
   * into intersected_coverage_glyphs / RangeRecord::intersects as the
   * glyphs being intersected against the trusted coverage records. */
  hb_codepoint_t seed_glyphs[6];
  seed_glyphs[0] = 0;
  seed_glyphs[1] = (hb_codepoint_t) (raw_seed0 & 0xFFFFu);
  seed_glyphs[2] = (hb_codepoint_t) ((raw_seed0 >> 16) & 0xFFFFu);
  seed_glyphs[3] = (hb_codepoint_t) (raw_seed1 & 0xFFFFu);
  seed_glyphs[4] = (hb_codepoint_t) ((raw_seed1 >> 16) & 0xFFFFu);
  seed_glyphs[5] = (hb_codepoint_t) (raw_text & 0xFFFFu);

  /* An optional feature derived from the fuzz bytes, enabled across the
   * whole buffer, to vary which GSUB lookups the closure recurses into. */
  hb_feature_t feature;
  feature.tag = (hb_tag_t) raw_feat;
  feature.value = raw_feat & 1;
  feature.start = HB_FEATURE_GLOBAL_START;
  feature.end = HB_FEATURE_GLOBAL_END;
  unsigned num_features = (raw_feat & 0x100) ? 1u : 0u;

  hb_script_t script = HB_SCRIPT_INVALID;
  switch (raw_script & 0x7)
  {
    case 0: script = HB_SCRIPT_LATIN; break;
    case 1: script = HB_SCRIPT_ARABIC; break;
    case 2: script = HB_SCRIPT_DEVANAGARI; break;
    case 3: script = HB_SCRIPT_HAN; break;
    case 4: script = HB_SCRIPT_HEBREW; break;
    case 5: script = HB_SCRIPT_THAI; break;
    case 6: script = HB_SCRIPT_COMMON; break;
    default: script = HB_SCRIPT_INVALID; break;
  }

  /* Primary route: shape-closure with the carved parameters. */
  run_shape_closure (font, text, 8, script,
		     num_features ? &feature : nullptr, num_features,
		     seed_glyphs, 6);

  /* Re-entrant pass with a different (mirrored) text ordering and no
   * features, to drive the same sub-tables through a second closure run. */
  hb_codepoint_t text2[8];
  for (unsigned i = 0; i < 8; i++)
    text2[i] = text[7 - i];
  run_shape_closure (font, text2, 8, HB_SCRIPT_INVALID,
		     nullptr, 0,
		     seed_glyphs, 6);

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}