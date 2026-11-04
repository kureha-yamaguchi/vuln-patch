#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: OT::chain_context_closure_lookup.
 *
 * Route taken that NO accepted harness uses:
 *   build a font with a GSUB whose lookup is a ChainContextSubst (LookupType 6)
 *   Format 3 subtable, then drive the closure via the SHAPING entry point
 *   hb_ot_shape_glyphs_closure() -> hb_ot_layout_lookups_substitute_closure()
 *   -> ChainContextFormat3::closure -> chain_context_closure_lookup ->
 *   intersected_glyphs_func over Coverage/RangeRecord arrays.
 *
 * This is a distinct public entry point (hb_ot_shape_glyphs_closure, via
 * hb_font/hb_buffer) from the subset path all prior harnesses use, and it
 * targets the chained-context closure machinery (H2) rather than the Format3
 * context path of the original PoC.
 *
 * Compiled with exceptions disabled, so no try/catch.
 */

static void put16 (uint8_t *p, unsigned v)
{
  p[0] = (v >> 8) & 0xff;
  p[1] = v & 0xff;
}

/* Build a minimal sfnt with a GSUB table containing a ChainContextSubst
 * Format3 lookup. Counts / sequenceIndex / coverage offsets are spliced from
 * the fuzz bytes so the fuzzer owns the fields that matter. */
static hb_blob_t *
build_font (const uint8_t *data, size_t size)
{
  /* Carve controlling fields from the fuzz input. */
  unsigned backtrackCount = size > 0 ? data[0] & 0x07 : 1;
  unsigned inputCount     = size > 1 ? data[1] & 0x07 : 1;
  unsigned lookaheadCount = size > 2 ? data[2] & 0x07 : 1;
  unsigned lookupCount    = size > 3 ? data[3] & 0x07 : 1;
  unsigned seqIndex       = size > 4 ? data[4] : 1;
  unsigned llIndex        = size > 5 ? data[5] : 0;
  unsigned covFormat      = size > 6 ? (1 + (data[6] & 1)) : 2; /* 1 or 2 */
  unsigned rangeOrGlyphCt = size > 7 ? data[7] : 3;

  if (backtrackCount == 0) backtrackCount = 1;
  if (inputCount == 0) inputCount = 1;
  if (lookaheadCount == 0) lookaheadCount = 1;
  if (lookupCount == 0) lookupCount = 1;

  /* ---- Build the ChainContextSubst Format3 subtable ---- */
  static uint8_t subtable[4096];
  uint8_t *s = subtable;
  memset (subtable, 0, sizeof (subtable));

  /* subtable header: format */
  put16 (s + 0, 3);
  unsigned off = 2;

  /* backtrack coverage count + offsets */
  put16 (s + off, backtrackCount); off += 2;
  unsigned backtrack_off_pos = off;
  off += 2 * backtrackCount;

  /* input coverage count + offsets */
  put16 (s + off, inputCount); off += 2;
  unsigned input_off_pos = off;
  off += 2 * inputCount;

  /* lookahead coverage count + offsets */
  put16 (s + off, lookaheadCount); off += 2;
  unsigned lookahead_off_pos = off;
  off += 2 * lookaheadCount;

  /* lookup record count + records */
  put16 (s + off, lookupCount); off += 2;
  for (unsigned i = 0; i < lookupCount; i++)
  {
    put16 (s + off, seqIndex); off += 2;       /* sequenceIndex (fuzzer-owned) */
    put16 (s + off, llIndex);  off += 2;       /* lookupListIndex */
  }

  /* Emit one shared Coverage table; point every coverage offset at it
   * (coverage offsets are relative to subtable start). Deliberately make the
   * coverage declare more records than actually fit, so RangeRecord reads can
   * run past the sanitized extent. */
  unsigned cov_off = off;
  if (covFormat == 1)
  {
    put16 (s + off, 1); off += 2;              /* CoverageFormat1 */
    put16 (s + off, rangeOrGlyphCt); off += 2; /* glyphCount (possibly inflated) */
    /* emit only a couple of glyph ids; declared count may be larger */
    unsigned emit = rangeOrGlyphCt < 2 ? rangeOrGlyphCt : 2;
    for (unsigned i = 0; i < emit; i++) { put16 (s + off, 'A' + i); off += 2; }
  }
  else
  {
    put16 (s + off, 2); off += 2;              /* CoverageFormat2 */
    put16 (s + off, rangeOrGlyphCt); off += 2; /* rangeCount (possibly inflated) */
    /* emit only one RangeRecord; declared count may be larger -> OOB read */
    put16 (s + off, 'A'); off += 2;            /* first */
    put16 (s + off, 'Z'); off += 2;            /* last */
    put16 (s + off, 0);   off += 2;            /* startCoverageIndex */
  }

  /* Point all coverage offsets at the single coverage table. */
  for (unsigned i = 0; i < backtrackCount; i++) put16 (s + backtrack_off_pos + 2 * i, cov_off);
  for (unsigned i = 0; i < inputCount;     i++) put16 (s + input_off_pos     + 2 * i, cov_off);
  for (unsigned i = 0; i < lookaheadCount; i++) put16 (s + lookahead_off_pos + 2 * i, cov_off);

  unsigned subtable_len = off;

  /* ---- Build the Lookup table (LookupType 6 = ChainContextSubst) ---- */
  static uint8_t lookup[4200];
  memset (lookup, 0, sizeof (lookup));
  uint8_t *l = lookup;
  put16 (l + 0, 6);   /* lookupType */
  put16 (l + 2, 0);   /* lookupFlag */
  put16 (l + 4, 1);   /* subTableCount */
  put16 (l + 6, 8);   /* subtable offset (relative to lookup start) */
  memcpy (l + 8, subtable, subtable_len);
  unsigned lookup_len = 8 + subtable_len;

  /* ---- LookupList ---- */
  static uint8_t lookupList[4300];
  memset (lookupList, 0, sizeof (lookupList));
  put16 (lookupList + 0, 1);   /* lookupCount */
  put16 (lookupList + 2, 4);   /* offset to lookup[0] */
  memcpy (lookupList + 4, lookup, lookup_len);
  unsigned lookupList_len = 4 + lookup_len;

  /* ---- FeatureList (1 feature referencing lookup 0) ---- */
  static uint8_t featureList[64];
  memset (featureList, 0, sizeof (featureList));
  put16 (featureList + 0, 1);              /* featureCount */
  memcpy (featureList + 2, "liga", 4);     /* featureTag */
  put16 (featureList + 6, 8);              /* feature offset */
  /* Feature table at +8 */
  put16 (featureList + 8, 0);              /* featureParams */
  put16 (featureList + 10, 1);             /* lookupIndexCount */
  put16 (featureList + 12, 0);             /* lookupListIndex[0] */
  unsigned featureList_len = 14;

  /* ---- ScriptList (DFLT script, default langsys, feature 0) ---- */
  static uint8_t scriptList[64];
  memset (scriptList, 0, sizeof (scriptList));
  put16 (scriptList + 0, 1);               /* scriptCount */
  memcpy (scriptList + 2, "DFLT", 4);      /* scriptTag */
  put16 (scriptList + 6, 8);               /* script offset */
  /* Script table at +8 */
  put16 (scriptList + 8, 4);               /* defaultLangSys offset (rel to script) */
  put16 (scriptList + 10, 0);              /* langSysCount */
  /* LangSys at scriptList+8+4 = +12 */
  put16 (scriptList + 12, 0);              /* lookupOrderOffset */
  put16 (scriptList + 14, 0xFFFF);         /* requiredFeatureIndex */
  put16 (scriptList + 16, 1);              /* featureIndexCount */
  put16 (scriptList + 18, 0);              /* featureIndex[0] */
  unsigned scriptList_len = 20;

  /* ---- GSUB header ---- */
  static uint8_t gsub[9000];
  memset (gsub, 0, sizeof (gsub));
  put16 (gsub + 0, 1);   /* major version */
  put16 (gsub + 2, 0);   /* minor version */
  unsigned gsub_off = 10;

  unsigned o_scriptList = gsub_off;
  memcpy (gsub + gsub_off, scriptList, scriptList_len); gsub_off += scriptList_len;
  unsigned o_featureList = gsub_off;
  memcpy (gsub + gsub_off, featureList, featureList_len); gsub_off += featureList_len;
  unsigned o_lookupList = gsub_off;
  memcpy (gsub + gsub_off, lookupList, lookupList_len); gsub_off += lookupList_len;

  put16 (gsub + 4, o_scriptList);
  put16 (gsub + 6, o_featureList);
  put16 (gsub + 8, o_lookupList);
  unsigned gsub_len = gsub_off;

  /* Mix some fuzz bytes into the GSUB tail region to let mutations vary the
   * truncated coverage. */
  if (size > 8)
  {
    unsigned n = size - 8;
    if (n > 64) n = 64;
    for (unsigned i = 0; i < n && (cov_off + i + 10) < gsub_len; i++)
      gsub[o_lookupList + cov_off + i] ^= data[8 + i];
  }

  /* ---- Build the sfnt wrapper (single GSUB table) ---- */
  unsigned num_tables = 1;
  unsigned header_len = 12 + 16 * num_tables;
  unsigned total = header_len + ((gsub_len + 3) & ~3u);
  uint8_t *font = (uint8_t *) calloc (1, total);
  if (!font) return nullptr;

  put16 (font + 0, 0x0001);   /* sfnt version 1.0 (hi) */
  put16 (font + 2, 0x0000);   /* (lo) */
  put16 (font + 4, num_tables);
  put16 (font + 6, 0);        /* searchRange */
  put16 (font + 8, 0);        /* entrySelector */
  put16 (font + 10, 0);       /* rangeShift */

  uint8_t *rec = font + 12;
  memcpy (rec + 0, "GSUB", 4);
  put16 (rec + 4, 0); put16 (rec + 6, 0);           /* checksum */
  rec[8] = (header_len >> 24) & 0xff;
  rec[9] = (header_len >> 16) & 0xff;
  rec[10] = (header_len >> 8) & 0xff;
  rec[11] = header_len & 0xff;                        /* offset */
  rec[12] = (gsub_len >> 24) & 0xff;
  rec[13] = (gsub_len >> 16) & 0xff;
  rec[14] = (gsub_len >> 8) & 0xff;
  rec[15] = gsub_len & 0xff;                          /* length */

  memcpy (font + header_len, gsub, gsub_len);

  hb_blob_t *blob = hb_blob_create ((const char *) font, total,
                                    HB_MEMORY_MODE_WRITABLE, font, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8)
    return 0;

  hb_blob_t *blob = build_font (data, size);
  if (!blob)
    return 0;

  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob);
  if (!face)
    return 0;

  hb_font_t *font = hb_font_create (face);
  if (!font)
  {
    hb_face_destroy (face);
    return 0;
  }

  /*
   * NEW ROUTE: drive the GSUB closure through the shaping entry point rather
   * than through the subset plan. hb_ot_shape_glyphs_closure() calls
   * hb_ot_layout_lookups_substitute_closure(), which dispatches into
   * ChainContextSubst::closure -> chain_context_closure_lookup (H2 site).
   */
  hb_buffer_t *buffer = hb_buffer_create ();
  if (buffer)
  {
    /* Seed the buffer with glyphs/codepoints carved from the fuzz input so
     * closure recursion has active glyphs to intersect against. */
    unsigned n = size > 32 ? 16 : (unsigned) (size / 2);
    for (unsigned i = 0; i < n; i++)
      hb_buffer_add (buffer, (hb_codepoint_t) ('A' + (data[i % size] & 0x1f)), i);

    /* Also add a couple of fixed codepoints that match the emitted coverage. */
    hb_buffer_add (buffer, (hb_codepoint_t) 'A', n);
    hb_buffer_add (buffer, (hb_codepoint_t) 'Z', n + 1);

    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_from_string ("en", -1));

    hb_set_t *glyphs = hb_set_create ();
    if (glyphs)
    {
      hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
      hb_set_destroy (glyphs);
    }

    hb_buffer_destroy (buffer);
  }

  hb_font_destroy (font);
  hb_face_destroy (face);

  return 0;
}