#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * H3 harness: OT::CoverageFormat2::intersected_coverage_glyphs.
 *
 * Route: hb_subset() over a PoC-style GSUB container whose ContextFormat3
 * subtable resolves a Coverage offset to a CoverageFormat2 table whose
 * rangeCount is inflated so RangeRecord entries are read past the sanitized
 * blob (the OOB 16-bit BEInt read named in the crash).
 *
 * Unlike earlier harnesses in the set we drive the subset only through the
 * sanitized subset-plan path (hb_subset), never the raw layout-closure APIs
 * that caused the harness-fault SEGVs. The fuzzer owns the Coverage table's
 * coverageFormat / rangeCount / RangeRecord bytes.
 */

static inline void
w16 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) (v >> 8);
  p[1] = (uint8_t) (v & 0xff);
}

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
  for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
    hb_set_add (codepoints, cp);

  hb_face_t *result = hb_subset (face, input);
  if (result)
  {
    hb_blob_t *blob = hb_face_reference_blob (result);
    unsigned int length;
    const char *bdata = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (bdata[i]) ++bytes_count;
    (void) bytes_count;
    hb_blob_destroy (blob);
    hb_face_destroy (result);
  }

  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /*
   * Build a container IN THE HARNESS that carries a GSUB table with a
   * ContextFormat3 subtable + a CoverageFormat2 whose rangeCount/RangeRecord
   * fields are fuzzer-controlled. We splice fuzz bytes into those fields so
   * the fuzzer starts inside the right dialect, and we also still forward the
   * whole (data,size) as a face so the recorded PoC remains a valid seed.
   */

  /* First, drive the PoC bytes themselves straight through hb_subset: this is
   * the anchor path (the recorded PoC was shaped for a subset fuzzer). */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);
    trySubset (face, false);
    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /*
   * Second, synthesise a minimal GSUB-only font where the Coverage table's
   * coverageFormat / rangeCount / RangeRecord bytes come from the fuzz input,
   * so the fuzzer can inflate rangeCount beyond the table extent and reach the
   * CoverageFormat2::intersected_coverage_glyphs OOB read.
   */
  if (size >= 8)
  {
    /* Carve controlling fields from the fuzz bytes. */
    unsigned covFormat = ((unsigned) data[0] << 8) | data[1];
    unsigned rangeCount = ((unsigned) data[2] << 8) | data[3];
    unsigned rr_first = ((unsigned) data[4] << 8) | data[5];
    unsigned rr_last = ((unsigned) data[6] << 8) | data[7];

    /* Layout of the synthetic font:
     *   sfnt header (1 table: GSUB)
     *   GSUB table:
     *     Version 1.0
     *     ScriptList, FeatureList, LookupList offsets
     *     ScriptList with 1 script 'DFLT' -> default langsys -> feature 0
     *     FeatureList with 1 feature 'test' -> lookup 0
     *     LookupList with 1 lookup, LookupType 6 (ContextSubst)
     *       subtable: ContextFormat3
     *         glyphCount, lookupCount, coverage offsets..., LookupRecords...
     *       Coverage: CoverageFormat2 (fuzzer-controlled format/count/records)
     */

    uint8_t gsub[512];
    memset (gsub, 0, sizeof (gsub));
    unsigned p = 0;

    /* GSUB header */
    w16 (gsub + 0, 1); w16 (gsub + 2, 0);          /* version 1.0 */
    /* offsets filled later */
    unsigned off_scriptlist, off_featurelist, off_lookuplist;

    /* We'll build sections sequentially after the 10-byte header. */
    p = 10;

    /* ScriptList */
    off_scriptlist = p;
    w16 (gsub + p, 1); p += 2;                      /* scriptCount */
    gsub[p++] = 'D'; gsub[p++] = 'F'; gsub[p++] = 'L'; gsub[p++] = 'T'; /* tag */
    unsigned scriptrec_off_pos = p;                 /* offset to Script from ScriptList */
    w16 (gsub + p, 0); p += 2;
    unsigned script_off = p - off_scriptlist;
    w16 (gsub + scriptrec_off_pos, script_off);
    /* Script table */
    unsigned script_tbl = p;
    unsigned defls_off_pos = p;                     /* defaultLangSys offset */
    w16 (gsub + p, 0); p += 2;
    w16 (gsub + p, 0); p += 2;                      /* langSysCount = 0 */
    unsigned defls_off = p - script_tbl;
    w16 (gsub + defls_off_pos, defls_off);
    /* default LangSys */
    w16 (gsub + p, 0); p += 2;                      /* lookupOrderOffset */
    w16 (gsub + p, 0xffff); p += 2;                 /* reqFeatureIndex = none */
    w16 (gsub + p, 1); p += 2;                      /* featureIndexCount */
    w16 (gsub + p, 0); p += 2;                      /* featureIndex[0] = 0 */

    /* FeatureList */
    off_featurelist = p;
    w16 (gsub + p, 1); p += 2;                      /* featureCount */
    gsub[p++] = 't'; gsub[p++] = 'e'; gsub[p++] = 's'; gsub[p++] = 't';
    unsigned featrec_off_pos = p;
    w16 (gsub + p, 0); p += 2;
    unsigned feat_off = p - off_featurelist;
    w16 (gsub + featrec_off_pos, feat_off);
    /* Feature table */
    unsigned feat_tbl = p;
    w16 (gsub + p, 0); p += 2;                      /* featureParams */
    w16 (gsub + p, 1); p += 2;                      /* lookupIndexCount */
    w16 (gsub + p, 0); p += 2;                      /* lookupListIndex[0] = 0 */
    (void) feat_tbl;

    /* LookupList */
    off_lookuplist = p;
    w16 (gsub + p, 1); p += 2;                      /* lookupCount */
    unsigned lookup_off_pos = p;
    w16 (gsub + p, 0); p += 2;
    unsigned lookup_off = p - off_lookuplist;
    w16 (gsub + lookup_off_pos, lookup_off);
    /* Lookup table */
    unsigned lookup_tbl = p;
    w16 (gsub + p, 6); p += 2;                      /* lookupType = ContextSubst */
    w16 (gsub + p, 0); p += 2;                      /* lookupFlag */
    w16 (gsub + p, 1); p += 2;                      /* subTableCount */
    unsigned subtbl_off_pos = p;
    w16 (gsub + p, 0); p += 2;
    unsigned subtbl_off = p - lookup_tbl;
    w16 (gsub + subtbl_off_pos, subtbl_off);

    /* ContextFormat3 subtable */
    unsigned ctx_tbl = p;
    w16 (gsub + p, 3); p += 2;                      /* format = 3 */
    w16 (gsub + p, 1); p += 2;                      /* glyphCount (inputCount) = 1 */
    w16 (gsub + p, 1); p += 2;                      /* lookupCount = 1 */
    unsigned cov_off_pos = p;                       /* coverageOffset[0] */
    w16 (gsub + p, 0); p += 2;
    /* LookupRecord[0] */
    w16 (gsub + p, 0); p += 2;                      /* sequenceIndex = 0 */
    w16 (gsub + p, 0); p += 2;                      /* lookupListIndex = 0 */

    /* Coverage table (fuzzer-controlled) */
    unsigned cov_off = p - ctx_tbl;
    w16 (gsub + cov_off_pos, cov_off);
    unsigned cov_tbl = p;
    w16 (gsub + p, covFormat); p += 2;              /* coverageFormat (fuzzed) */
    w16 (gsub + p, rangeCount); p += 2;             /* rangeCount (fuzzed, may be inflated) */
    /* Emit a couple of real RangeRecords, the rest are implied past table end. */
    unsigned emit = rangeCount;
    if (emit > 4) emit = 4;                         /* keep table small; rangeCount still huge */
    for (unsigned i = 0; i < emit; i++)
    {
      w16 (gsub + p, rr_first + i); p += 2;         /* first (fuzzed) */
      w16 (gsub + p, rr_last + i);  p += 2;         /* last (fuzzed) */
      w16 (gsub + p, 0);            p += 2;          /* startCoverageIndex */
      if (p + 6 > sizeof (gsub)) break;
    }
    (void) cov_tbl;

    unsigned gsub_len = p;

    /* Fill GSUB top offsets. */
    w16 (gsub + 4, off_scriptlist);
    w16 (gsub + 6, off_featurelist);
    w16 (gsub + 8, off_lookuplist);

    /* Build an sfnt wrapping this single GSUB table. */
    unsigned header = 12 + 16;                      /* sfnt header + 1 table record */
    unsigned total = header + ((gsub_len + 3) & ~3u);
    uint8_t *font = (uint8_t *) malloc (total);
    if (font)
    {
      memset (font, 0, total);
      /* sfnt header */
      w16 (font + 0, 0x0001); w16 (font + 2, 0x0000); /* version 1.0 */
      w16 (font + 4, 1);                              /* numTables */
      w16 (font + 6, 16);                             /* searchRange */
      w16 (font + 8, 0);                              /* entrySelector */
      w16 (font + 10, 0);                             /* rangeShift */
      /* table record for GSUB */
      font[12] = 'G'; font[13] = 'S'; font[14] = 'U'; font[15] = 'B';
      /* checksum (ignored) */
      font[16] = font[17] = font[18] = font[19] = 0;
      /* offset */
      font[20] = (uint8_t) (header >> 24);
      font[21] = (uint8_t) (header >> 16);
      font[22] = (uint8_t) (header >> 8);
      font[23] = (uint8_t) (header);
      /* length */
      font[24] = (uint8_t) (gsub_len >> 24);
      font[25] = (uint8_t) (gsub_len >> 16);
      font[26] = (uint8_t) (gsub_len >> 8);
      font[27] = (uint8_t) (gsub_len);

      memcpy (font + header, gsub, gsub_len);

      hb_blob_t *blob = hb_blob_create ((const char *) font, total,
                                        HB_MEMORY_MODE_READONLY, nullptr, nullptr);
      hb_face_t *face = hb_face_create (blob, 0);
      trySubset (face, false);
      hb_face_destroy (face);
      hb_blob_destroy (blob);

      free (font);
    }
  }

  return 0;
}