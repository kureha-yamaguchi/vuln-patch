#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/* Helpers to emit big-endian values into a growing buffer. */
static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/*
 * Build a minimal sfnt carrying a GPOS table whose single lookup is a
 * Context (format 3) positioning lookup referencing a Coverage table whose
 * rangeCount / RangeRecord array is taken straight from the fuzz bytes.
 *
 * Route: hb_subset() with GPOS kept (not in drop_tables) drives
 *   _populate_gids_to_retain -> _gpos_closure_lookups_features ->
 *   GPOS closure -> context_closure_lookup -> context_closure_recurse_lookups
 *   -> intersected_coverage_glyphs -> RangeRecord::intersects -> BEInt read.
 *
 * The fuzzer owns the GPOS Coverage bytes, so the 2-byte reads of
 * first/last run off the sanitized blob exactly as in the root cause,
 * but reached through the GPOS (not GSUB) closure path.
 */
static hb_blob_t *
build_gpos_font (const uint8_t *data, size_t size)
{
  /* We need some fuzz payload for the Coverage region. */
  const uint8_t *cov_src = data;
  size_t cov_len = size;

  /* Keep container work small/bounded. */
  if (cov_len > 1024) cov_len = 1024;

  /* ---- Build GPOS table body ---- */
  /* Layout (offsets relative to GPOS start):
   *   0  GPOS header (version 1.0, scriptListOffset, featureListOffset, lookupListOffset)
   *  10  ScriptList
   *      LookupList
   *      FeatureList
   *      Lookup (type 8 = contextual positioning)  -- wait GPOS context is type 7
   *      ContextFormat3 subtable
   *      Coverage (fuzzer-controlled)
   */

  /* We lay the table out in a fixed-size scratch buffer. */
  static uint8_t gpos[4096];
  memset (gpos, 0, sizeof (gpos));

  unsigned p = 0;

  /* GPOS header */
  unsigned off_header = p;
  put32 (gpos + p, 0x00010000); p += 4;   /* version 1.0 */
  unsigned off_scriptListOff = p; p += 2;  /* scriptListOffset */
  unsigned off_featureListOff = p; p += 2; /* featureListOffset */
  unsigned off_lookupListOff = p; p += 2;  /* lookupListOffset */

  /* ScriptList: one script 'DFLT' with a default langsys using feature 0 */
  unsigned off_scriptList = p;
  put16 (gpos + p, 1); p += 2;             /* scriptCount */
  memcpy (gpos + p, "DFLT", 4); p += 4;    /* scriptTag */
  unsigned off_scriptRecordOff = p; p += 2;/* offset to Script table (from ScriptList) */
  unsigned off_scriptTable = p;
  put16 (gpos + off_scriptRecordOff, off_scriptTable - off_scriptList);
  unsigned off_defaultLangSysOff = p; p += 2; /* defaultLangSys offset (from Script) */
  put16 (gpos + p, 0); p += 2;             /* langSysCount */
  unsigned off_langSys = p;
  put16 (gpos + off_defaultLangSysOff, off_langSys - off_scriptTable);
  put16 (gpos + p, 0); p += 2;             /* lookupOrderOffset (NULL) */
  put16 (gpos + p, 0); p += 2;             /* requiredFeatureIndex */
  put16 (gpos + p, 1); p += 2;             /* featureIndexCount */
  put16 (gpos + p, 0); p += 2;             /* featureIndices[0] = 0 */

  /* FeatureList: one feature using lookup 0 */
  unsigned off_featureList = p;
  put16 (gpos + p, 1); p += 2;             /* featureCount */
  memcpy (gpos + p, "test", 4); p += 4;    /* featureTag */
  unsigned off_featureRecordOff = p; p += 2;
  unsigned off_featureTable = p;
  put16 (gpos + off_featureRecordOff, off_featureTable - off_featureList);
  put16 (gpos + p, 0); p += 2;             /* featureParamsOffset */
  put16 (gpos + p, 1); p += 2;             /* lookupIndexCount */
  put16 (gpos + p, 0); p += 2;             /* lookupListIndices[0] = 0 */

  /* LookupList: one lookup, type 7 = Contextual positioning */
  unsigned off_lookupList = p;
  put16 (gpos + p, 1); p += 2;             /* lookupCount */
  unsigned off_lookupOff = p; p += 2;      /* offset to Lookup (from LookupList) */
  unsigned off_lookup = p;
  put16 (gpos + off_lookupOff, off_lookup - off_lookupList);
  put16 (gpos + p, 7); p += 2;             /* lookupType = 7 (context positioning) */
  put16 (gpos + p, 0); p += 2;             /* lookupFlag */
  put16 (gpos + p, 1); p += 2;             /* subTableCount */
  unsigned off_subtableOff = p; p += 2;    /* subtable offset (from Lookup) */

  /* ContextFormat3 subtable */
  unsigned off_subtable = p;
  put16 (gpos + off_subtableOff, off_subtable - off_lookup);
  put16 (gpos + p, 3); p += 2;             /* format = 3 (CoverageBasedContext) */
  put16 (gpos + p, 1); p += 2;             /* glyphCount (inputCount) = 1 */
  put16 (gpos + p, 1); p += 2;             /* lookupCount = 1 */
  unsigned off_covOff = p; p += 2;         /* coverageOffset[0] (from subtable start) */
  /* LookupRecord[0]: sequenceIndex, lookupListIndex */
  put16 (gpos + p, 0); p += 2;             /* sequenceIndex = 0 */
  put16 (gpos + p, 0); p += 2;             /* lookupListIndex = 0 */

  /* Coverage table: fuzzer controlled. Default to CoverageFormat2 with a
   * rangeCount and RangeRecord array carved from the fuzz input. */
  unsigned off_coverage = p;
  put16 (gpos + off_covOff, off_coverage - off_subtable);

  /* Splice the fuzz bytes directly into the coverage region so the
   * fuzzer owns format, rangeCount, and the RangeRecord entries. */
  unsigned avail = (unsigned) (sizeof (gpos) - p);
  unsigned take = (unsigned) cov_len;
  if (take > avail) take = avail;
  if (take == 0) {
    /* Minimal degenerate CoverageFormat2 with an oversized rangeCount so
     * the RangeRecord walk reads past the truncated table. */
    put16 (gpos + p, 2); p += 2;           /* coverageFormat = 2 */
    put16 (gpos + p, 0xffff); p += 2;      /* rangeCount huge, no records follow */
  } else {
    memcpy (gpos + p, cov_src, take);
    p += take;
  }

  unsigned gpos_len = p;

  /* Fix up the GPOS header offsets (all relative to GPOS table start). */
  put16 (gpos + off_scriptListOff,  off_scriptList  - off_header);
  put16 (gpos + off_featureListOff, off_featureList - off_header);
  put16 (gpos + off_lookupListOff,  off_lookupList  - off_header);

  /* ---- Assemble the sfnt wrapper with one table: GPOS ---- */
  unsigned numTables = 1;
  unsigned sfnt_hdr = 12 + 16 * numTables;
  unsigned total = sfnt_hdr + ((gpos_len + 3) & ~3u);

  uint8_t *font = (uint8_t *) malloc (total);
  if (!font) return nullptr;
  memset (font, 0, total);

  /* Offset table */
  put32 (font + 0, 0x00010000);            /* sfnt version */
  put16 (font + 4, numTables);             /* numTables */
  put16 (font + 6, 16);                    /* searchRange */
  put16 (font + 8, 0);                     /* entrySelector */
  put16 (font + 10, 0);                    /* rangeShift */

  /* Table record for GPOS */
  unsigned rec = 12;
  memcpy (font + rec, "GPOS", 4);
  put32 (font + rec + 4, 0);               /* checkSum (ignored) */
  put32 (font + rec + 8, sfnt_hdr);        /* offset */
  put32 (font + rec + 12, gpos_len);       /* length */

  memcpy (font + sfnt_hdr, gpos, gpos_len);

  hb_blob_t *blob = hb_blob_create ((const char *) font, total,
                                    HB_MEMORY_MODE_WRITABLE, font, free);
  return blob;
}

/*
 * Drive hb_subset with GPOS KEPT (dropped: GSUB, GDEF) so the GPOS closure
 * path runs over the fuzzer-owned Coverage table — the H6 sibling route.
 */
static void
run_gpos_subset (hb_face_t *face, const hb_codepoint_t *text, int text_len)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  /* Keep GPOS so close_over_gpos is enabled; drop GSUB/GDEF so we exercise
   * the GPOS branch distinct from the already-covered GSUB routes. */
  hb_set_t *drop = hb_subset_input_drop_tables_set (input);
  hb_set_add (drop, HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_add (drop, HB_TAG ('G', 'D', 'E', 'F'));
  hb_set_del (drop, HB_TAG ('G', 'P', 'O', 'S'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (int i = 0; i < text_len; i++)
    hb_set_add (codepoints, text[i]);

  hb_face_t *result = hb_subset (face, input);
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  /* -------- Route A: anchor on the recorded PoC dialect --------
   * Feed (data, size) to hb_face_create exactly as the reference harness
   * does, then drive the GPOS closure path through hb_subset. This keeps
   * the PoC seed meaningful: the PoC already carries a GPOS table and the
   * mutator can steer it. */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    const hb_codepoint_t text[] =
      { 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2', '3' };
    run_gpos_subset (face, text, (int) (sizeof (text) / sizeof (text[0])));

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* -------- Route B: synthetic GPOS container (the H6 variant) --------
   * Build a valid sfnt with a GPOS Context(format 3) lookup whose Coverage
   * bytes come straight from the fuzz input. This starts the mutator inside
   * the correct dialect: scripts/features/lookups are well-formed so the
   * GPOS closure reaches the Coverage read, and the fuzzer owns rangeCount
   * and the RangeRecord first/last fields that drive the overflowing
   * 2-byte read. */
  {
    hb_blob_t *blob = build_gpos_font (data, size);
    if (blob) {
      hb_face_t *face = hb_face_create (blob, 0);

      /* Use glyph ids near the controlled coverage ranges so intersects()
       * is likely to walk the RangeRecord array. */
      const hb_codepoint_t text[] =
        { 0, 1, 2, 3, 4, 5, 10, 20, 50, 100, 0xFFFE };
      run_gpos_subset (face, text, (int) (sizeof (text) / sizeof (text[0])));

      hb_face_destroy (face);
      hb_blob_destroy (blob);
    }
  }

  return 0;
}