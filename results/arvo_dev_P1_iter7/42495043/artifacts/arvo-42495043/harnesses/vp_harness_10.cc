#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

#include "hb-ot.h"

#include <vector>

static inline void put16 (std::vector<uint8_t> &v, unsigned x)
{ v.push_back ((x >> 8) & 0xFF); v.push_back (x & 0xFF); }
static inline void put32 (std::vector<uint8_t> &v, uint32_t x)
{ put16 (v, x >> 16); put16 (v, x & 0xFFFF); }
static inline void set16 (std::vector<uint8_t> &v, size_t off, unsigned x)
{ v[off] = (x >> 8) & 0xFF; v[off + 1] = x & 0xFF; }
static inline void set32 (std::vector<uint8_t> &v, size_t off, uint32_t x)
{ set16 (v, off, x >> 16); set16 (v, off + 2, x & 0xFFFF); }

/* Build sfnt { GSUB, maxp } where the GSUB has one script/feature/lookup whose
 * subtable points at a CoverageFormat2 with a fuzzer-owned rangeCount and
 * fuzzer-owned RangeRecord bytes (possibly fewer than rangeCount*6). */
static std::vector<uint8_t>
build_font (const uint8_t *data, size_t size)
{
  std::vector<uint8_t> font;
  if (size < 7) return font;
  uint8_t sel = data[0];
  unsigned rangeCount = (data[1] << 8) | data[2];   /* unclamped */
  unsigned aux = (data[3] << 8) | data[4];          /* delta or seqIndex */
  unsigned numGlyphs = (data[5] << 8) | data[6];
  const uint8_t *payload = data + 7;
  size_t plen = size - 7;
  if (plen > 1024) plen = 1024;

  std::vector<uint8_t> g;
  put32 (g, 0x00010000);
  put16 (g, 10); put16 (g, 30); put16 (g, 44);
  /* ScriptList @10 */
  put16 (g, 1); put32 (g, HB_TAG ('D','F','L','T')); put16 (g, 8);
  /* Script @18 */
  put16 (g, 4); put16 (g, 0);
  /* LangSys @22 */
  put16 (g, 0); put16 (g, 0xFFFF); put16 (g, 1); put16 (g, 0);
  /* FeatureList @30 */
  put16 (g, 1); put32 (g, HB_TAG ('l','i','g','a')); put16 (g, 8);
  /* Feature @38 */
  put16 (g, 0); put16 (g, 1); put16 (g, 0);
  /* LookupList @44 */
  put16 (g, 1); put16 (g, 4);
  /* Lookup @48 */
  unsigned type = (sel & 1) ? 5 : 1;
  put16 (g, type); put16 (g, 0); put16 (g, 1); put16 (g, 8);
  /* Subtable @56 */
  if (type == 1)
  {
    put16 (g, 1); put16 (g, 6); put16 (g, aux);
  }
  else
  {
    put16 (g, 3); put16 (g, 1); put16 (g, 1); put16 (g, 12);
    put16 (g, aux); put16 (g, (sel >> 1) & 1 ? 0 : 0);
  }
  /* Coverage */
  put16 (g, (sel & 4) ? 1 : 2);
  put16 (g, rangeCount);
  g.insert (g.end (), payload, payload + plen);
  while (g.size () & 3) g.push_back (0);

  std::vector<uint8_t> m;
  put32 (m, 0x00005000); put16 (m, numGlyphs);
  while (m.size () & 3) m.push_back (0);

  put32 (font, 0x00010000);
  put16 (font, 2); put16 (font, 32); put16 (font, 1); put16 (font, 0);
  size_t rec = font.size ();
  font.resize (font.size () + 32, 0);
  size_t gsub_off = font.size ();
  font.insert (font.end (), g.begin (), g.end ());
  size_t maxp_off = font.size ();
  font.insert (font.end (), m.begin (), m.end ());

  set32 (font, rec + 0, HB_TAG ('G','S','U','B'));
  set32 (font, rec + 8, gsub_off);
  set32 (font, rec + 12, g.size ());
  set32 (font, rec + 16, HB_TAG ('m','a','x','p'));
  set32 (font, rec + 24, maxp_off);
  set32 (font, rec + 28, 6);
  return font;
}

static const hb_codepoint_t fixed_text[] =
{
  'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
  '3', '@', '_', '%', '&', ')', '*', '$', '!'
};

/* Collection-side traversal of layout tables (collect_features /
 * lookup_collect_glyphs / would_substitute / shape_glyphs_closure). */
static void
explore_layout (hb_face_t *face)
{
  const hb_tag_t tables[2] = { HB_OT_TAG_GSUB, HB_OT_TAG_GPOS };
  for (unsigned t = 0; t < 2; t++)
  {
    hb_set_t *features = hb_set_create ();
    hb_ot_layout_collect_features (face, tables[t], nullptr, nullptr, nullptr, features);
    hb_set_destroy (features);

    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, tables[t], nullptr, nullptr, nullptr, lookups);

    hb_set_t *before = hb_set_create ();
    hb_set_t *input = hb_set_create ();
    hb_set_t *after = hb_set_create ();
    hb_set_t *output = hb_set_create ();

    unsigned n = 0;
    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookups, &li) && n++ < 64)
    {
      hb_set_clear (before); hb_set_clear (input);
      hb_set_clear (after); hb_set_clear (output);
      hb_ot_layout_lookup_collect_glyphs (face, tables[t], li,
					  before, input, after, output);
      if (t == 0)
      {
	hb_codepoint_t gl[2] = {0, 0};
	hb_codepoint_t g = HB_SET_VALUE_INVALID;
	unsigned k = 0;
	while (k < 2 && hb_set_next (input, &g)) gl[k++] = g;
	if (k)
	{
	  hb_ot_layout_lookup_would_substitute (face, li, gl, k, true);
	  hb_ot_layout_lookup_would_substitute (face, li, gl, k, false);
	}
      }
    }
    hb_set_destroy (before); hb_set_destroy (input);
    hb_set_destroy (after); hb_set_destroy (output);
    hb_set_destroy (lookups);
  }

  hb_font_t *font = hb_font_create (face);
  hb_buffer_t *buf = hb_buffer_create ();
  for (unsigned i = 0; i < sizeof (fixed_text) / sizeof (fixed_text[0]); i++)
    hb_buffer_add (buf, fixed_text[i], i);
  hb_buffer_set_content_type (buf, HB_BUFFER_CONTENT_TYPE_UNICODE);
  hb_buffer_guess_segment_properties (buf);
  hb_set_t *closure = hb_set_create ();
  hb_ot_shape_glyphs_closure (font, buf, nullptr, 0, closure);
  hb_set_destroy (closure);
  hb_buffer_destroy (buf);
  hb_font_destroy (font);
}

static void
trySubset (hb_face_t *face, const hb_codepoint_t text[], int text_length,
	   uint8_t flags)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, flags & 1);
  hb_subset_input_set_retain_gids (input, flags & 4);
  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  if (!(flags & 2))
  {
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));
  }
  for (int i = 0; i < text_length; i++)
    hb_set_add (codepoints, text[i]);
  hb_face_t *result = hb_subset (face, input);
  {
    hb_blob_t *blob = hb_face_reference_blob (result);
    unsigned int length;
    const char *d = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (d[i]) ++bytes_count;
    (void) bytes_count;
    hb_blob_destroy (blob);
  }
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* New route on the raw input: collection traversals before subsetting. */
  explore_layout (face);

  /* Synthesized sfnt+GSUB with fuzzer-owned CoverageFormat2 ranges. */
  std::vector<uint8_t> synth = build_font (data, size);
  if (!synth.empty ())
  {
    hb_blob_t *sblob = hb_blob_create ((const char *) synth.data (), synth.size (),
				       HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *sface = hb_face_create (sblob, 0);
    explore_layout (sface);
    trySubset (sface, fixed_text, sizeof (fixed_text) / sizeof (fixed_text[0]), 0);
    hb_face_destroy (sface);
    hb_blob_destroy (sblob);
  }

  /* Anchor: same mapping as the reference harness. */
  trySubset (face, fixed_text, sizeof (fixed_text) / sizeof (fixed_text[0]), 0);

  hb_codepoint_t text_from_data[16];
  if (size > sizeof (text_from_data) + 1)
  {
    memcpy (text_from_data, data + size - sizeof (text_from_data),
	    sizeof (text_from_data));
    uint8_t flags = data[size - sizeof (text_from_data) - 1];
    trySubset (face, text_from_data, 16, flags);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}