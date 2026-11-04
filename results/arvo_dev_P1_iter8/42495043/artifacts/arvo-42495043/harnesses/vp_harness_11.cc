#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Public entry points we use that aren't declared in hb-subset.h: declare via hb-ot.h.
 * hb_ot_layout_lookup_substitute_closure and hb_ot_layout_lookups_substitute_closure
 * are declared in hb-ot-layout.h (pulled in by hb-ot.h). */

static void put_u16 (uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF); }
static void put_u32 (uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v & 0xFF);
}

/*
 * Build a minimal font with a single GSUB table containing one LookupList
 * with a SingleSubstFormat1 subtable. The coverage offset and deltaGlyphID
 * (and the coverage table body) are fuzzer-owned, so a corrupt/out-of-bounds
 * coverage offset drives OT::closure's "this+coverage" iterator past the
 * sanitized blob extent -- the sibling of the PoC's coverage OOB read.
 *
 * sfnt layout:
 *   offset table: 1 table ('GSUB')
 *   GSUB:
 *     Header (10 bytes): version 1.0, ScriptList off, FeatureList off, LookupList off
 *     ScriptList (minimal, empty)
 *     FeatureList (minimal, empty)
 *     LookupList: 1 lookup -> SingleSubst
 *       Lookup: lookupType=1, lookupFlag=0, subTableCount=1, subtableOffset
 *         SingleSubstFormat1: format=1, coverageOffset (FUZZED), deltaGlyphID (FUZZED)
 *           Coverage (format 1): glyph count + glyph array (FUZZED body)
 */
static hb_blob_t *
build_gsub_font (const uint8_t *data, size_t size)
{
  /* Carve controlling fields from the fuzz input. */
  uint16_t fuzz_cov_off  = 0;
  uint16_t fuzz_delta    = 0;
  uint16_t fuzz_cov_cnt  = 0;
  const uint8_t *cov_body = nullptr;
  size_t cov_body_len = 0;

  if (size >= 6)
  {
    fuzz_cov_off = (uint16_t)((data[0] << 8) | data[1]);
    fuzz_delta   = (uint16_t)((data[2] << 8) | data[3]);
    fuzz_cov_cnt = (uint16_t)((data[4] << 8) | data[5]);
    cov_body = data + 6;
    cov_body_len = size - 6;
  }

  /* Clamp the amount of fuzz-controlled coverage body we splice in so the font
   * stays small; keep cov count fuzzer-owned (NOT clamped to the real array). */
  size_t cov_glyph_bytes = cov_body_len;
  if (cov_glyph_bytes > 256) cov_glyph_bytes = 256;

  /* --- Build GSUB table in a growable buffer --- */
  /* We'll compute offsets as we go. */

  /* GSUB header */
  const unsigned GSUB_HDR = 10;

  /* Empty ScriptList: scriptCount=0 -> 2 bytes */
  const unsigned SCRIPTLIST = 2;
  /* Empty FeatureList: featureCount=0 -> 2 bytes */
  const unsigned FEATURELIST = 2;

  /* LookupList: lookupCount=1 (2) + 1 offset (2) = 4 */
  const unsigned LOOKUPLIST_HDR = 4;
  /* Lookup: type(2)+flag(2)+subTableCount(2)+1 offset(2) = 8 */
  const unsigned LOOKUP = 8;
  /* SingleSubstFormat1: format(2)+coverageOffset(2)+deltaGlyphID(2) = 6 */
  const unsigned SUBST = 6;
  /* Coverage format1: format(2)+glyphCount(2)+glyphArray(cov_glyph_bytes) */
  const unsigned COVERAGE = 4 + (unsigned)cov_glyph_bytes;

  unsigned off_scriptlist  = GSUB_HDR;
  unsigned off_featurelist = off_scriptlist + SCRIPTLIST;
  unsigned off_lookuplist  = off_featurelist + FEATURELIST;
  unsigned off_lookup      = off_lookuplist + LOOKUPLIST_HDR;
  unsigned off_subst       = off_lookup + LOOKUP;
  unsigned off_coverage    = off_subst + SUBST;

  unsigned gsub_len = off_coverage + COVERAGE;

  uint8_t *gsub = (uint8_t *) calloc (1, gsub_len);
  if (!gsub) return nullptr;

  /* GSUB header */
  put_u32 (gsub + 0, 0x00010000u);           /* version 1.0 */
  put_u16 (gsub + 4, (uint16_t) off_scriptlist);
  put_u16 (gsub + 6, (uint16_t) off_featurelist);
  put_u16 (gsub + 8, (uint16_t) off_lookuplist);

  /* ScriptList: count=0 */
  put_u16 (gsub + off_scriptlist, 0);

  /* FeatureList: count=0 */
  put_u16 (gsub + off_featurelist, 0);

  /* LookupList */
  put_u16 (gsub + off_lookuplist + 0, 1);                              /* lookupCount */
  put_u16 (gsub + off_lookuplist + 2, (uint16_t)(off_lookup - off_lookuplist)); /* lookup offset (relative to lookuplist) */

  /* Lookup */
  put_u16 (gsub + off_lookup + 0, 1);   /* lookupType = SingleSubst */
  put_u16 (gsub + off_lookup + 2, 0);   /* lookupFlag */
  put_u16 (gsub + off_lookup + 4, 1);   /* subTableCount */
  put_u16 (gsub + off_lookup + 6, (uint16_t)(off_subst - off_lookup)); /* subtable offset (relative to lookup) */

  /* SingleSubstFormat1 */
  put_u16 (gsub + off_subst + 0, 1);           /* substFormat = 1 */
  /* Coverage offset relative to subst table: default to valid, but XOR with fuzz
   * so the fuzzer can drive it anywhere (including out of bounds). */
  {
    uint16_t valid_rel = (uint16_t)(off_coverage - off_subst);
    uint16_t cov_off = (uint16_t)(valid_rel ^ fuzz_cov_off);
    put_u16 (gsub + off_subst + 2, cov_off);   /* coverageOffset (FUZZED) */
  }
  put_u16 (gsub + off_subst + 4, fuzz_delta);  /* deltaGlyphID (FUZZED) */

  /* Coverage format1 */
  put_u16 (gsub + off_coverage + 0, 1);            /* coverageFormat = 1 */
  put_u16 (gsub + off_coverage + 2, fuzz_cov_cnt); /* glyphCount (FUZZED, may exceed array) */
  if (cov_glyph_bytes)
    memcpy (gsub + off_coverage + 4, cov_body, cov_glyph_bytes);

  /* --- Wrap GSUB into an sfnt with a single table --- */
  const unsigned SFNT_HDR = 12;
  const unsigned REC = 16;
  unsigned table_start = SFNT_HDR + REC;
  unsigned pad = (4 - (gsub_len & 3)) & 3;
  unsigned font_len = table_start + gsub_len + pad;

  uint8_t *font = (uint8_t *) calloc (1, font_len);
  if (!font) { free (gsub); return nullptr; }

  /* Offset table */
  put_u32 (font + 0, 0x00010000u);  /* sfnt version */
  put_u16 (font + 4, 1);            /* numTables */
  put_u16 (font + 6, 16);           /* searchRange */
  put_u16 (font + 8, 0);            /* entrySelector */
  put_u16 (font + 10, 0);           /* rangeShift */

  /* Table record for 'GSUB' */
  font[SFNT_HDR + 0] = 'G';
  font[SFNT_HDR + 1] = 'S';
  font[SFNT_HDR + 2] = 'U';
  font[SFNT_HDR + 3] = 'B';
  put_u32 (font + SFNT_HDR + 4, 0);            /* checksum */
  put_u32 (font + SFNT_HDR + 8, table_start);  /* offset */
  put_u32 (font + SFNT_HDR + 12, gsub_len);    /* length */

  memcpy (font + table_start, gsub, gsub_len);
  free (gsub);

  hb_blob_t *blob = hb_blob_create ((const char *) font, font_len,
                                    HB_MEMORY_MODE_WRITABLE, font, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 6)
    return 0;

  hb_blob_t *blob = build_gsub_font (data, size);
  if (!blob)
    return 0;

  hb_face_t *face = hb_face_create (blob, 0);

  /* NEW ROUTE: drive GSUB lookup closure directly through the public
   * hb_ot_layout_lookup_substitute_closure entry point, which is the
   * immediate caller of OT::closure in the static call graph and is not
   * exercised by any accepted harness. Seed the glyph set so the coverage
   * filter / closure iterator actually runs over the (possibly OOB)
   * coverage table. */
  {
    /* Collect the GSUB lookups so we drive real lookup indices, then run
     * the set-based closure (hb_ot_layout_lookups_substitute_closure) too. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    /* Per-lookup substitute closure: direct route into OT::closure. */
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 8; g++)
      hb_set_add (glyphs, g);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookups, &li))
    {
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
    }
    /* Also drive index 0 explicitly (handles the empty-collect case). */
    hb_ot_layout_lookup_substitute_closure (face, 0, glyphs);

    /* Set-based closure through the full lookup set as a second route. */
    {
      hb_set_t *glyphs2 = hb_set_create ();
      for (hb_codepoint_t g = 0; g < 8; g++)
        hb_set_add (glyphs2, g);
      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs2);
      hb_set_destroy (glyphs2);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Finally, also push the same crafted font through the subset path so the
   * anchored PoC mapping (and its own closure path) still runs on mutations. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *cps = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t c = 'A'; c <= 'Z'; c++)
        hb_set_add (cps, c);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}