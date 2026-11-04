#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H4: OT::intersected_coverage_glyphs with a CoverageFormat1 (glyph array)
 * Coverage.
 *
 * Root cause: context-closure code drives intersected_glyphs_func over the
 * Coverage/RangeRecord arrays that back a GSUB ContextFormat subtable without
 * validating that the arrays' declared lengths stay inside the sanitized blob.
 * The PoC reached CoverageFormat2::intersected_coverage_glyphs (RangeRecord
 * array). This harness steers toward the sibling format, CoverageFormat1,
 * whose intersected_coverage_glyphs reads glyphArray[i] for count =
 * glyphArray.len with the same unbounded assumption.
 *
 * Route: build a GSUB container in the harness whose ContextFormat subtable
 * references a CoverageFormat1 Coverage with an inflated glyphCount, then drive
 * the real public subset-closure API (hb_subset) over it. We give the fuzzer
 * ownership of coverageFormat / glyphCount / the glyph array so it can make the
 * declared length exceed the actual table extent.
 *
 * We deliberately pass the whole (data,size) to hb_subset the same way the
 * reference harness does (through a READONLY blob and hb_face_create), so the
 * recorded PoC remains a valid seed: the first call below drives the raw bytes.
 * The second call drives a harness-built GSUB dialect to anchor the sibling
 * route.
 */

static void
trySubset (hb_face_t *face, bool drop_layout)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  if (!drop_layout)
  {
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));
  }

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  /* A handful of codepoints to seed the glyph closure. */
  for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
    hb_set_add (codepoints, cp);
  for (hb_codepoint_t cp = '0'; cp <= '9'; cp++)
    hb_set_add (codepoints, cp);

  hb_face_t *result = hb_subset (face, input);
  hb_face_destroy (result);

  hb_subset_input_destroy (input);
}

/* ---- big-endian helpers ---- */
static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v)
{ p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff; }

/*
 * Build a minimal single-table ('GSUB') font whose GSUB holds a LookupType 5
 * (Context) ContextFormat3 subtable referencing a CoverageFormat1 Coverage
 * with a fuzzer-controlled (possibly inflated) glyphCount and glyph array, and
 * a LookupRecord whose sequenceIndex is fuzzer-controlled. Returns a malloc'd
 * buffer (caller frees) and sets *out_len.
 *
 * Layout mirrors the OpenType spec closely enough that the sanitizer and the
 * closure dispatcher take the ContextFormat3 branch and call
 * Coverage::intersected_coverage_glyphs over the Format1 Coverage.
 */
static uint8_t *
build_gsub_font (const uint8_t *data, size_t size, size_t *out_len)
{
  /* Carve controlling fields from the fuzz bytes. */
  unsigned glyphCount   = (size >= 2) ? ((data[0] << 8) | data[1]) : 1;
  unsigned seqIndex     = (size >= 3) ? data[2] : 0;
  unsigned lookupListIdx= (size >= 4) ? data[3] : 0;
  unsigned inputCount   = (size >= 5) ? data[4] : 1;
  unsigned covFormat    = (size >= 6) ? (data[5] & 1 ? 1 : 1) : 1; /* force Format1 */
  (void) covFormat;

  if (inputCount == 0) inputCount = 1;
  if (inputCount > 8)  inputCount = 8; /* keep input[] offset array small */

  /* We keep the *physical* glyph array small (so the table is truncated)
     while letting glyphCount be large: that is the whole point. */
  unsigned physGlyphs = (size >= 8) ? (data[6] % 4) : 1;
  if (physGlyphs == 0) physGlyphs = 1;

  /* ---- Coverage (Format1) table ---- */
  /* uint16 coverageFormat (=1), uint16 glyphCount, uint16 glyphArray[physGlyphs] */
  unsigned cov_size = 2 + 2 + 2 * physGlyphs;
  uint8_t cov[2 + 2 + 2 * 4];
  memset (cov, 0, sizeof (cov));
  put16 (cov + 0, 1);           /* coverageFormat = 1 (glyph array) */
  put16 (cov + 2, glyphCount);  /* declared count -- fuzzer owned, may be huge */
  for (unsigned i = 0; i < physGlyphs; i++)
  {
    unsigned g = 1;
    if (size >= (size_t) (8 + 2 * i + 1))
      g = (data[8 + 2 * i] << 8) | data[8 + 2 * i + 1];
    put16 (cov + 4 + 2 * i, g & 0xffff);
  }

  /* ---- ContextFormat3 subtable ----
     uint16 format (=3)
     uint16 glyphCount (number of input coverage offsets == inputCount)
     uint16 lookupCount (=1)
     Offset16 coverageOffsets[glyphCount]
     SequenceLookupRecord lookupRecords[lookupCount] { uint16 seqIndex; uint16 lookupListIndex; } */
  unsigned ctx_hdr = 2 + 2 + 2;
  unsigned ctx_cov_offs = 2 * inputCount;
  unsigned ctx_recs = 4; /* one record */
  unsigned ctx_size = ctx_hdr + ctx_cov_offs + ctx_recs;

  /* Lookup table:
     uint16 lookupType (=5 Context)
     uint16 lookupFlag (=0)
     uint16 subTableCount (=1)
     Offset16 subtableOffsets[1] */
  unsigned lookup_hdr = 2 + 2 + 2 + 2;

  /* LookupList:
     uint16 lookupCount (=1)
     Offset16 lookupOffsets[1] */
  unsigned lookuplist_hdr = 2 + 2;

  /* FeatureList: uint16 featureCount (=0) */
  unsigned featurelist = 2;
  /* ScriptList:  uint16 scriptCount (=0) */
  unsigned scriptlist = 2;

  /* GSUB header:
     uint16 majorVersion (=1), uint16 minorVersion (=0),
     Offset16 scriptListOffset, Offset16 featureListOffset, Offset16 lookupListOffset */
  unsigned gsub_hdr = 2 + 2 + 2 + 2 + 2;

  /* Lay out the GSUB blob contiguously:
       [gsub_hdr][scriptlist][featurelist][lookuplist_hdr][lookup_hdr]
       [ctx subtable][coverage] */
  unsigned off_scriptlist = gsub_hdr;
  unsigned off_featurelist = off_scriptlist + scriptlist;
  unsigned off_lookuplist = off_featurelist + featurelist;
  unsigned off_lookup = off_lookuplist + lookuplist_hdr;
  unsigned off_ctx = off_lookup + lookup_hdr;
  unsigned off_cov = off_ctx + ctx_size;
  unsigned gsub_total = off_cov + cov_size;

  uint8_t *gsub = (uint8_t *) calloc (1, gsub_total);
  if (!gsub) return nullptr;

  /* GSUB header */
  put16 (gsub + 0, 1);                                   /* major */
  put16 (gsub + 2, 0);                                   /* minor */
  put16 (gsub + 4, off_scriptlist);                      /* scriptList */
  put16 (gsub + 6, off_featurelist);                     /* featureList */
  put16 (gsub + 8, off_lookuplist);                      /* lookupList */

  /* ScriptList: zero scripts */
  put16 (gsub + off_scriptlist, 0);
  /* FeatureList: zero features */
  put16 (gsub + off_featurelist, 0);

  /* LookupList */
  put16 (gsub + off_lookuplist + 0, 1);                  /* lookupCount */
  put16 (gsub + off_lookuplist + 2, off_lookup - off_lookuplist); /* offset to Lookup */

  /* Lookup */
  put16 (gsub + off_lookup + 0, 5);                      /* lookupType = Context */
  put16 (gsub + off_lookup + 2, 0);                      /* lookupFlag */
  put16 (gsub + off_lookup + 4, 1);                      /* subTableCount */
  put16 (gsub + off_lookup + 6, off_ctx - off_lookup);  /* subtable offset */

  /* ContextFormat3 subtable */
  put16 (gsub + off_ctx + 0, 3);                         /* format = 3 */
  put16 (gsub + off_ctx + 2, inputCount);               /* glyphCount (coverage offsets) */
  put16 (gsub + off_ctx + 4, 1);                         /* lookupCount */
  for (unsigned i = 0; i < inputCount; i++)
    put16 (gsub + off_ctx + ctx_hdr + 2 * i, off_cov - off_ctx); /* all point at the Format1 coverage */
  /* lookup record */
  put16 (gsub + off_ctx + ctx_hdr + ctx_cov_offs + 0, seqIndex & 0xffff);
  put16 (gsub + off_ctx + ctx_hdr + ctx_cov_offs + 2, lookupListIdx & 0xffff);

  /* Coverage (Format1) */
  memcpy (gsub + off_cov, cov, cov_size);

  /* ---- wrap the GSUB blob in a single-table sfnt ----
     Offset table:
       uint32 sfntVersion
       uint16 numTables (=1)
       uint16 searchRange, entrySelector, rangeShift
     Table record:
       uint32 tag ('GSUB')
       uint32 checkSum
       uint32 offset
       uint32 length
  */
  unsigned off_table_dir = 12;
  unsigned num_tables = 1;
  unsigned rec_size = 16;
  unsigned table_offset = off_table_dir + num_tables * rec_size;
  /* 4-byte align */
  unsigned pad = (4 - (table_offset & 3)) & 3;
  table_offset += pad;

  unsigned font_total = table_offset + gsub_total;
  /* 4-byte align tail too */
  unsigned tail_pad = (4 - (font_total & 3)) & 3;
  font_total += tail_pad;

  uint8_t *font = (uint8_t *) calloc (1, font_total);
  if (!font) { free (gsub); return nullptr; }

  put32 (font + 0, 0x00010000);          /* sfntVersion */
  put16 (font + 4, num_tables);          /* numTables */
  put16 (font + 6, 16);                  /* searchRange */
  put16 (font + 8, 0);                   /* entrySelector */
  put16 (font + 10, 0);                  /* rangeShift */

  uint8_t *rec = font + off_table_dir;
  memcpy (rec + 0, "GSUB", 4);           /* tag */
  put32 (rec + 4, 0);                    /* checkSum (ignored) */
  put32 (rec + 8, table_offset);         /* offset */
  put32 (rec + 12, gsub_total);          /* length */

  memcpy (font + table_offset, gsub, gsub_total);
  free (gsub);

  *out_len = font_total;
  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* --- Anchor: drive the raw PoC bytes through the same mapping as the
     reference harness, so the recorded seed still reaches the closure path. */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    trySubset (face, /*drop_layout=*/false);

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* --- Sibling route (H4): synthesize a GSUB ContextFormat3 subtable whose
     Coverage is Format1 (glyph array) with a fuzzer-controlled, possibly
     inflated glyphCount, then drive the same public subset-closure API over
     it. This steers execution into Coverage::intersected_coverage_glyphs for
     the CoverageFormat1 variant rather than the CoverageFormat2 one the PoC
     hit. */
  if (size >= 2)
  {
    size_t font_len = 0;
    uint8_t *font = build_gsub_font (data, size, &font_len);
    if (font)
    {
      hb_blob_t *blob = hb_blob_create ((const char *) font, (unsigned) font_len,
                                        HB_MEMORY_MODE_READONLY, nullptr, nullptr);
      hb_face_t *face = hb_face_create (blob, 0);

      /* Keep layout tables (GSUB) so the closure actually runs. */
      trySubset (face, /*drop_layout=*/false);

      hb_face_destroy (face);
      hb_blob_destroy (blob);
      free (font);
    }
  }

  return 0;
}