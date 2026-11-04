#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"
#include "hb-ot.h"

/* see src/failing-alloc.c */
extern "C" int alloc_state;

/* ---- helpers to build a big-endian OpenType container in memory ---- */

static void put16 (std::vector<uint8_t> &b, size_t off, uint16_t v)
{
  b[off]   = (uint8_t) (v >> 8);
  b[off+1] = (uint8_t) (v & 0xFF);
}
static void put32 (std::vector<uint8_t> &b, size_t off, uint32_t v)
{
  b[off]   = (uint8_t) (v >> 24);
  b[off+1] = (uint8_t) (v >> 16);
  b[off+2] = (uint8_t) (v >> 8);
  b[off+3] = (uint8_t) (v & 0xFF);
}
static void app16 (std::vector<uint8_t> &b, uint16_t v)
{
  b.push_back ((uint8_t) (v >> 8));
  b.push_back ((uint8_t) (v & 0xFF));
}

/*
 * Build an sfnt with a single GSUB table containing one lookup of type 6
 * (ChainContext) in format 3.  The backtrack/input/lookahead coverage
 * tables are built from fuzz-controlled bytes (format, counts, entries)
 * so the array lengths and first/last fields are trusted-from-file and
 * can run off the sanitized blob end — driving H5 (ChainContextFormat3
 * recurse path into intersected_coverage_glyphs / RangeRecord::intersects).
 */
static std::vector<uint8_t>
build_gsub_chaincontext (const uint8_t *data, size_t size)
{
  /* ---- Build the GSUB table body ---- */
  std::vector<uint8_t> gsub;

  /* GSUB header: version 1.0, ScriptList, FeatureList, LookupList offsets */
  gsub.resize (10, 0);
  put32 (gsub, 0, 0x00010000); /* version 1.0 */
  /* offsets filled in below */

  /* -------- ScriptList: 1 script "DFLT" with default langsys -------- */
  size_t scriptListOff = gsub.size ();
  {
    app16 (gsub, 1);                 /* scriptCount */
    /* ScriptRecord */
    gsub.push_back ('D'); gsub.push_back ('F');
    gsub.push_back ('L'); gsub.push_back ('T');
    size_t scriptOffPos = gsub.size ();
    app16 (gsub, 0);                 /* script offset (patch) */

    size_t scriptTableOff = gsub.size ();
    put16 (gsub, scriptOffPos, (uint16_t) (scriptTableOff - scriptListOff));

    /* Script table */
    size_t defLangSysOffPos = gsub.size ();
    app16 (gsub, 0);                 /* defaultLangSys offset (patch) */
    app16 (gsub, 0);                 /* langSysCount */

    size_t langSysOff = gsub.size ();
    put16 (gsub, defLangSysOffPos, (uint16_t) (langSysOff - scriptTableOff));
    /* LangSys table */
    app16 (gsub, 0);                 /* lookupOrderOffset */
    app16 (gsub, 0);                 /* requiredFeatureIndex */
    app16 (gsub, 1);                 /* featureIndexCount */
    app16 (gsub, 0);                 /* featureIndices[0] */
  }

  /* -------- FeatureList: 1 feature "test" -> lookup 0 -------- */
  size_t featureListOff = gsub.size ();
  {
    app16 (gsub, 1);                 /* featureCount */
    gsub.push_back ('t'); gsub.push_back ('e');
    gsub.push_back ('s'); gsub.push_back ('t');
    size_t featOffPos = gsub.size ();
    app16 (gsub, 0);                 /* feature offset (patch) */

    size_t featTableOff = gsub.size ();
    put16 (gsub, featOffPos, (uint16_t) (featTableOff - featureListOff));
    app16 (gsub, 0);                 /* featureParams */
    app16 (gsub, 1);                 /* lookupIndexCount */
    app16 (gsub, 0);                 /* lookupListIndices[0] */
  }

  /* -------- LookupList: 1 lookup, type 6 (ChainContext) -------- */
  size_t lookupListOff = gsub.size ();
  {
    app16 (gsub, 1);                 /* lookupCount */
    size_t lookupOffPos = gsub.size ();
    app16 (gsub, 0);                 /* lookup offset (patch) */

    size_t lookupTableOff = gsub.size ();
    put16 (gsub, lookupOffPos, (uint16_t) (lookupTableOff - lookupListOff));

    app16 (gsub, 6);                 /* lookupType = ChainContext */
    app16 (gsub, 0);                 /* lookupFlag */
    app16 (gsub, 1);                 /* subTableCount */
    size_t subOffPos = gsub.size ();
    app16 (gsub, 0);                 /* subtable offset (patch) */

    size_t subTableOff = gsub.size ();
    put16 (gsub, subOffPos, (uint16_t) (subTableOff - lookupTableOff));

    /* ---- ChainContextFormat3 subtable ----
     *  format (2)
     *  backtrackGlyphCount (2)
     *  backtrackCoverageOffsets[backtrackGlyphCount] (2 each)
     *  inputGlyphCount (2)
     *  inputCoverageOffsets[inputGlyphCount] (2 each)
     *  lookaheadGlyphCount (2)
     *  lookaheadCoverageOffsets[lookaheadGlyphCount] (2 each)
     *  seqLookupCount (2)
     *  seqLookupRecords[seqLookupCount] (seqIndex 2, lookupIndex 2)
     */

    /* carve counts from fuzz bytes (whole range, unclamped) */
    uint16_t backtrackCount = 0, inputCount = 1, lookaheadCount = 0;
    uint16_t seqIndex = 0, lookupListIndex = 0;
    if (size >= 2) backtrackCount = (uint16_t) data[0];
    if (size >= 3) inputCount     = (uint16_t) data[1];
    if (size >= 4) lookaheadCount = (uint16_t) data[2];
    if (size >= 6) seqIndex       = (uint16_t) ((data[3] << 8) | data[4]);
    if (size >= 7) lookupListIndex= (uint16_t) data[5];

    /* keep subtable sizes bounded so execution stays fast */
    if (backtrackCount > 8) backtrackCount = 8;
    if (inputCount == 0)    inputCount = 1;
    if (inputCount > 8)     inputCount = 8;
    if (lookaheadCount > 8) lookaheadCount = 8;

    app16 (gsub, 2);                 /* format 3 */

    app16 (gsub, backtrackCount);
    size_t backOffPos = gsub.size ();
    for (uint16_t i = 0; i < backtrackCount; i++) app16 (gsub, 0);

    app16 (gsub, inputCount);
    size_t inOffPos = gsub.size ();
    for (uint16_t i = 0; i < inputCount; i++) app16 (gsub, 0);

    app16 (gsub, lookaheadCount);
    size_t lookOffPos = gsub.size ();
    for (uint16_t i = 0; i < lookaheadCount; i++) app16 (gsub, 0);

    app16 (gsub, 1);                 /* seqLookupCount */
    app16 (gsub, seqIndex);          /* sequenceIndex (unclamped-ish) */
    app16 (gsub, lookupListIndex);   /* lookupListIndex */

    /* ---- Build the Coverage tables from fuzz payload ---- */
    /* Payload starts after the carved control bytes. */
    size_t payload_off = 7;
    size_t payload_pos = payload_off;

    auto emit_coverage = [&] (size_t offSlot, size_t slotIndex) -> void {
      size_t covOff = gsub.size ();
      put16 (gsub, offSlot + slotIndex * 2,
             (uint16_t) (covOff - subTableOff));

      /* carve coverage format and rangeCount/glyphCount from payload */
      uint16_t covFmt = 2;
      uint16_t cnt = 1;
      if (payload_pos < size) covFmt = (uint16_t) ((data[payload_pos] & 1) ? 2 : 1);
      payload_pos++;
      if (payload_pos < size) cnt = (uint16_t) data[payload_pos];
      payload_pos++;

      if (covFmt == 1)
      {
        /* CoverageFormat1: glyphCount, glyphArray[glyphCount] */
        if (cnt > 64) cnt = 64;
        app16 (gsub, 1);             /* coverageFormat = 1 */
        app16 (gsub, cnt);           /* glyphCount (trusted from file) */
        for (uint16_t i = 0; i < cnt; i++)
        {
          uint16_t g = 0;
          if (payload_pos + 1 < size)
            g = (uint16_t) ((data[payload_pos] << 8) | data[payload_pos + 1]);
          payload_pos += 2;
          app16 (gsub, g);
        }
      }
      else
      {
        /* CoverageFormat2: rangeCount, RangeRecord[rangeCount] (first,last,value) */
        if (cnt > 64) cnt = 64;
        app16 (gsub, 2);             /* coverageFormat = 2 */
        app16 (gsub, cnt);           /* rangeCount (trusted from file) */
        for (uint16_t i = 0; i < cnt; i++)
        {
          uint16_t first = 0, last = 0, value = 0;
          if (payload_pos + 1 < size)
            first = (uint16_t) ((data[payload_pos] << 8) | data[payload_pos + 1]);
          payload_pos += 2;
          if (payload_pos + 1 < size)
            last = (uint16_t) ((data[payload_pos] << 8) | data[payload_pos + 1]);
          payload_pos += 2;
          if (payload_pos + 1 < size)
            value = (uint16_t) ((data[payload_pos] << 8) | data[payload_pos + 1]);
          payload_pos += 2;
          app16 (gsub, first);
          app16 (gsub, last);
          app16 (gsub, value);
        }
      }
    };

    for (uint16_t i = 0; i < backtrackCount; i++) emit_coverage (backOffPos, i);
    for (uint16_t i = 0; i < inputCount; i++)     emit_coverage (inOffPos, i);
    for (uint16_t i = 0; i < lookaheadCount; i++) emit_coverage (lookOffPos, i);
  }

  /* patch GSUB header offsets */
  put16 (gsub, 4, (uint16_t) scriptListOff);
  put16 (gsub, 6, (uint16_t) featureListOff);
  put16 (gsub, 8, (uint16_t) lookupListOff);

  /* ---- Wrap GSUB in an sfnt with a minimal set of required tables ---- */
  /* We provide: cmap (minimal), maxp, GSUB. */

  /* Minimal maxp (version 0.5): numGlyphs */
  std::vector<uint8_t> maxp;
  maxp.resize (6, 0);
  put32 (maxp, 0, 0x00005000); /* version 0.5 */
  put16 (maxp, 4, 256);        /* numGlyphs */

  /* Minimal cmap: 0 tables */
  std::vector<uint8_t> cmap;
  cmap.resize (4, 0);
  put16 (cmap, 0, 0);          /* version */
  put16 (cmap, 2, 0);          /* numTables */

  struct Tab { const char *tag; std::vector<uint8_t> *body; };
  Tab tabs[] = {
    { "GSUB", &gsub },
    { "cmap", &cmap },
    { "maxp", &maxp },
  };
  const unsigned numTables = sizeof (tabs) / sizeof (tabs[0]);

  std::vector<uint8_t> font;
  size_t headerSize = 12 + numTables * 16;
  font.resize (headerSize, 0);

  put32 (font, 0, 0x00010000); /* sfnt version */
  put16 (font, 4, (uint16_t) numTables);
  /* searchRange / entrySelector / rangeShift left 0 (tolerated) */

  size_t recOff = 12;
  size_t dataOff = headerSize;
  for (unsigned i = 0; i < numTables; i++)
  {
    std::vector<uint8_t> &body = *tabs[i].body;
    /* pad each table to 4 bytes */
    while (body.size () % 4) body.push_back (0);

    put32 (font, recOff + 0,
           ((uint32_t) tabs[i].tag[0] << 24) |
           ((uint32_t) tabs[i].tag[1] << 16) |
           ((uint32_t) tabs[i].tag[2] << 8)  |
           ((uint32_t) tabs[i].tag[3]));
    put32 (font, recOff + 4, 0);                 /* checksum */
    put32 (font, recOff + 8, (uint32_t) dataOff);
    put32 (font, recOff + 12, (uint32_t) body.size ());

    font.insert (font.end (), body.begin (), body.end ());
    dataOff += body.size ();
    recOff += 16;
  }

  return font;
}

static void
run_subset (hb_face_t *face, bool retain_gids, bool drop_hints)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;
  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  /* keep layout tables so GSUB closure runs */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
    hb_set_add (codepoints, cp);
  for (hb_codepoint_t gid = 0; gid < 64; gid++)
    hb_set_add (codepoints, gid);

  hb_face_t *result = hb_subset (face, input);
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---- Route 1: the synthesized ChainContextFormat3 container (H5) ---- */
  std::vector<uint8_t> font = build_gsub_chaincontext (data, size);

  hb_blob_t *cblob = hb_blob_create ((const char *) font.data (),
                                     (unsigned) font.size (),
                                     HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *cface = hb_face_create (cblob, 0);

  /* Drive the GSUB closure machinery via the subset public API. */
  run_subset (cface, false, false);
  run_subset (cface, true, true);

  hb_face_destroy (cface);
  hb_blob_destroy (cblob);

  /* ---- Route 2: raw PoC bytes as a font through subset (keeps the
     recorded PoC a valid seed; exercises the ContextFormat3 anchor). ---- */
  hb_blob_t *rblob = hb_blob_create ((const char *) data, (unsigned) size,
                                     HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *rface = hb_face_create (rblob, 0);
  run_subset (rface, false, false);
  hb_face_destroy (rface);
  hb_blob_destroy (rblob);

  return 0;
}