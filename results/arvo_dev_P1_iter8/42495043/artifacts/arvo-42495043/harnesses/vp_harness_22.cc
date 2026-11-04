#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* Helpers to emit big-endian scalars into a growable buffer. */
static void put16 (uint8_t *&p, unsigned v) { *p++ = (v >> 8) & 0xff; *p++ = v & 0xff; }
static void put32 (uint8_t *&p, unsigned v) {
  *p++ = (v >> 24) & 0xff; *p++ = (v >> 16) & 0xff;
  *p++ = (v >> 8) & 0xff; *p++ = v & 0xff;
}

/*
 * Build an sfnt that contains a GSUB whose single lookup is LookupType 6
 * (ChainContextSubst), ChainContext Format 3, with Coverage offset arrays
 * for backtrack/input/lookahead and a LookupRecord array.
 *
 * Fields that control the root-cause (counts, Coverage offsets, sequenceIndex,
 * CoverageFormat2 rangeCount) are spliced from the fuzz bytes so libFuzzer has
 * the whole range -- they are deliberately NOT clamped to safe values.
 */
static hb_blob_t *
build_font (const uint8_t *data, size_t size)
{
  /* Carve a handful of controlling fields from the front of the input. */
  auto rd = [&] (size_t i) -> unsigned { return i < size ? data[i] : 0u; };

  unsigned backtrackCount = rd (0) & 0x3;        /* small */
  unsigned inputCount     = rd (1) & 0x7;        /* small */
  unsigned lookaheadCount = rd (2) & 0x3;        /* small */
  unsigned lookupCount    = (rd (3) & 0x3) + 1;  /* at least one record */
  unsigned seqIndex       = rd (4);              /* UNBOUNDED controller */
  unsigned lookupListIdx  = rd (5);              /* may recurse */
  unsigned covFormat      = (rd (6) & 1) ? 2 : 1;/* CoverageFormat1 or 2   */
  unsigned covCount       = rd (7);              /* inflated count (OOB)   */
  unsigned rr_first       = (rd (8) << 8) | rd (9);
  unsigned rr_last        = (rd (10) << 8) | rd (11);

  /* A single shared Coverage table placed right after the ChainContext body.
   * We make all Coverage offsets in the arrays point at it, so the fuzzer
   * can make counts/extents disagree with the sanitized blob extent. */

  uint8_t *buf = (uint8_t *) malloc (0x4000);
  if (!buf) return nullptr;
  memset (buf, 0, 0x4000);
  uint8_t *p = buf;

  /* ---- sfnt header: one table, GSUB ---- */
  put32 (p, 0x00010000);   /* sfnt version */
  put16 (p, 1);            /* numTables */
  put16 (p, 16);           /* searchRange */
  put16 (p, 0);            /* entrySelector */
  put16 (p, 0);            /* rangeShift */

  /* table record for GSUB; fill offset/length after we build the table */
  uint8_t *rec = p;
  put32 (p, HB_TAG ('G','S','U','B'));
  uint8_t *rec_off = p; put32 (p, 0);
  uint8_t *rec_len = p; put32 (p, 0);

  /* Align table start to 4 bytes. */
  while ((p - buf) & 3) *p++ = 0;
  uint8_t *gsub = p;

  /* ---- GSUB header (version 1.0) ---- */
  put16 (p, 1);  /* majorVersion */
  put16 (p, 0);  /* minorVersion */
  uint8_t *o_scriptList = p; put16 (p, 0);
  uint8_t *o_featureList = p; put16 (p, 0);
  uint8_t *o_lookupList = p; put16 (p, 0);

  /* ---- ScriptList (minimal: one script 'DFLT' with default langsys) ---- */
  put16 (gsub + 4, (unsigned) (p - gsub)); (void) o_scriptList;
  uint8_t *scriptList = p;
  put16 (p, 1);                       /* scriptCount */
  put32 (p, HB_TAG ('D','F','L','T'));
  uint8_t *o_script = p; put16 (p, 0);
  put16 (scriptList + 2 + 4, (unsigned) (p - scriptList)); (void) o_script;
  uint8_t *script = p;
  put16 (p, 4);                       /* defaultLangSys offset */
  put16 (p, 0);                       /* langSysCount */
  /* LangSys */
  put16 (p, 0);                       /* lookupOrderOffset */
  put16 (p, 0xFFFF);                  /* requiredFeatureIndex */
  put16 (p, 1);                       /* featureIndexCount */
  put16 (p, 0);                       /* featureIndex[0] */

  /* ---- FeatureList (one feature referencing lookup 0) ---- */
  put16 (gsub + 6, (unsigned) (p - gsub)); (void) o_featureList;
  uint8_t *featureList = p;
  put16 (p, 1);                       /* featureCount */
  put32 (p, HB_TAG ('t','e','s','t'));
  uint8_t *o_feature = p; put16 (p, 0);
  put16 (featureList + 2 + 4, (unsigned) (p - featureList)); (void) o_feature;
  uint8_t *feature = p;
  put16 (p, 0);                       /* featureParams */
  put16 (p, 1);                       /* lookupIndexCount */
  put16 (p, 0);                       /* lookupListIndex[0] */

  /* ---- LookupList with one Lookup (type 6, ChainContext) ---- */
  put16 (gsub + 8, (unsigned) (p - gsub)); (void) o_lookupList;
  uint8_t *lookupList = p;
  put16 (p, 1);                       /* lookupCount */
  uint8_t *o_lookup = p; put16 (p, 0);
  put16 (lookupList + 2, (unsigned) (p - lookupList)); (void) o_lookup;
  uint8_t *lookup = p;
  put16 (p, 6);                       /* lookupType = ChainContextSubst */
  put16 (p, 0);                       /* lookupFlag */
  put16 (p, 1);                       /* subTableCount */
  uint8_t *o_subtable = p; put16 (p, 0);
  put16 (lookup + 6, (unsigned) (p - lookup)); (void) o_subtable;

  /* ---- ChainContextSubst Format 3 ---- */
  uint8_t *sub = p;
  put16 (p, 3);                       /* substFormat = 3 */

  /* backtrack */
  put16 (p, backtrackCount);
  uint8_t *bt_offs = p;
  for (unsigned i = 0; i < backtrackCount; i++) put16 (p, 0);
  /* input */
  put16 (p, inputCount);
  uint8_t *in_offs = p;
  for (unsigned i = 0; i < inputCount; i++) put16 (p, 0);
  /* lookahead */
  put16 (p, lookaheadCount);
  uint8_t *la_offs = p;
  for (unsigned i = 0; i < lookaheadCount; i++) put16 (p, 0);
  /* lookup records */
  put16 (p, lookupCount);
  for (unsigned i = 0; i < lookupCount; i++)
  {
    put16 (p, seqIndex & 0xffff);         /* sequenceIndex (unvalidated)   */
    put16 (p, lookupListIdx & 0xffff);    /* lookupListIndex (may recurse) */
  }

  /* One shared Coverage table placed here; point all offset arrays at it. */
  while ((p - buf) & 1) *p++ = 0;
  uint8_t *coverage = p;
  unsigned cov_rel = (unsigned) (coverage - sub);

  uint8_t *w;
  w = bt_offs; for (unsigned i = 0; i < backtrackCount; i++) put16 (w, cov_rel);
  w = in_offs; for (unsigned i = 0; i < inputCount; i++)     put16 (w, cov_rel);
  w = la_offs; for (unsigned i = 0; i < lookaheadCount; i++) put16 (w, cov_rel);

  /* Coverage table (format 1 or 2) with a count driven by the fuzzer so it
   * can be inflated past the sanitized extent -- the root cause. */
  if (covFormat == 1)
  {
    put16 (p, 1);                    /* coverageFormat = 1 */
    put16 (p, covCount);             /* glyphCount (possibly inflated) */
    unsigned emit = covCount < 8 ? covCount : 8;
    for (unsigned i = 0; i < emit; i++) put16 (p, (rd (12 + i) & 0x7f) + 1);
  }
  else
  {
    put16 (p, 2);                    /* coverageFormat = 2 */
    put16 (p, covCount);             /* rangeCount (possibly inflated) */
    unsigned emit = covCount < 6 ? covCount : 6;
    for (unsigned i = 0; i < emit; i++)
    {
      put16 (p, (rr_first + i) & 0xffff);   /* startGlyphID (RangeRecord.first) */
      put16 (p, (rr_last + i) & 0xffff);    /* endGlyphID   (RangeRecord.last)  */
      put16 (p, i);                         /* startCoverageIndex */
    }
  }

  unsigned gsub_len = (unsigned) (p - gsub);
  unsigned gsub_off = (unsigned) (gsub - buf);
  w = rec_off; put32 (w, gsub_off);
  w = rec_len; put32 (w, gsub_len);
  (void) rec;

  unsigned total = (unsigned) (p - buf);
  hb_blob_t *blob = hb_blob_create ((const char *) buf, total,
                                    HB_MEMORY_MODE_WRITABLE, buf, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 16) return 0;

  /* Build a GSUB/ChainContextSubst font from the fuzz bytes. */
  hb_blob_t *blob = build_font (data, size);
  if (!blob) return 0;

  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob);

  /* ---------- NEW ROUTE 1: shaping-closure entry ---------- */
  /* Drive the GSUB closure via hb_ot_shape_glyphs_closure -> font/buffer path,
   * which reaches hb_ot_layout_lookups_substitute_closure and the ChainContext
   * closure machinery through a public entry no accepted harness uses. */
  try
  {
    hb_font_t *font = hb_font_create (face);
    if (font)
    {
      hb_buffer_t *buffer = hb_buffer_create ();
      if (buffer)
      {
        /* Seed buffer with a few codepoints carved from input tail. */
        unsigned n = (size >= 4) ? 4u : (unsigned) size;
        for (unsigned i = 0; i < n; i++)
          hb_buffer_add (buffer, (hb_codepoint_t) (data[size - 1 - i] | 1), i);
        hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
        hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
        hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
        hb_buffer_set_language (buffer, hb_language_get_default ());

        hb_set_t *glyphs = hb_set_create ();
        hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
        hb_set_destroy (glyphs);

        hb_buffer_destroy (buffer);
      }
      hb_font_destroy (font);
    }
  }
  catch (...) { hb_face_destroy (face); return 0; }

  /* ---------- NEW ROUTE 2: direct layout-closure API ---------- */
  /* Collect GSUB lookups and run the substitute-closure directly, driving the
   * ChainContext path once more with a fuzzer-chosen glyph seed. */
  try
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    for (unsigned i = 0; i < 8 && i < size; i++)
      hb_set_add (glyphs, (hb_codepoint_t) (data[i] | 1));

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }
  catch (...) { hb_face_destroy (face); return 0; }

  /* ---------- NEW ROUTE 3: subset path with layout retained ---------- */
  /* Mirror the ANCHOR mapping from the reference harness: drive hb_subset so
   * _gsub_closure_glyphs_lookups_features runs over the ChainContext lookup. */
  try
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      bool drop_hints  = data[0] & 1;
      bool retain_gids = data[0] & 4;
      hb_subset_input_set_drop_hints (input, drop_hints);
      hb_subset_input_set_retain_gids (input, retain_gids);

      /* Keep layout tables so GSUB closure runs. */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      for (unsigned i = 0; i < size && i < 32; i++)
        hb_set_add (codepoints, (hb_codepoint_t) (data[i] | 1));

      hb_face_t *result = hb_subset (face, input);
      if (result)
      {
        hb_blob_t *rblob = hb_face_reference_blob (result);
        unsigned length = 0;
        const char *d = hb_blob_get_data (rblob, &length);
        volatile unsigned acc = 0;
        for (unsigned i = 0; i < length; i++) if (d[i]) acc++;
        (void) acc;
        hb_blob_destroy (rblob);
        hb_face_destroy (result);
      }
      hb_subset_input_destroy (input);
    }
  }
  catch (...) { hb_face_destroy (face); return 0; }

  hb_face_destroy (face);
  return 0;
}