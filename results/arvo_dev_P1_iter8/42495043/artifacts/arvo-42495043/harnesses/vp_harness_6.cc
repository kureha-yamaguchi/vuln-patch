#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

#include <cstdint>
#include <cstddef>
#include <vector>

// Big-endian helpers for building an in-memory OpenType font.
static void put16(std::vector<uint8_t> &b, uint16_t v) {
  b.push_back((uint8_t)(v >> 8));
  b.push_back((uint8_t)(v & 0xff));
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
  b.push_back((uint8_t)(v >> 24));
  b.push_back((uint8_t)(v >> 16));
  b.push_back((uint8_t)(v >> 8));
  b.push_back((uint8_t)(v & 0xff));
}

// Build a GSUB table containing a ContextFormat3 subtable whose Coverage is
// CoverageFormat1 (glyph array). The glyphCount field is attacker-controlled
// (carved from the fuzz input) so it can exceed the actual table extent,
// exercising OT::intersected_coverage_glyphs (CoverageFormat1 variant) which
// reads glyphArray[i] for count=glyphArray.len without bounding to the blob.
static std::vector<uint8_t> build_gsub(uint16_t glyphCount,
                                       uint16_t inputCount,
                                       uint16_t seqIndex,
                                       uint16_t lookupListIndex,
                                       const uint8_t *extra, size_t extra_len)
{
  // --- GSUB header ---
  // We lay out:
  //   GSUB header (ScriptList, FeatureList, LookupList offsets)
  //   ScriptList (1 script -> 1 langsys -> feature 0)
  //   FeatureList (1 feature -> lookup 0)
  //   LookupList (1 lookup, type 6 = ContextSubst, 1 subtable)
  //   ContextFormat3 subtable (coverage offsets -> CoverageFormat1, lookup records)
  std::vector<uint8_t> g;

  const uint16_t kGSUBHeaderSize = 10; // ver(4) + 3 offsets(6)
  // Offsets computed below after we know sizes; build sub-blocks first.

  // ScriptList: count=1, {tag 'DFLT', offset}
  std::vector<uint8_t> scriptList;
  put16(scriptList, 1);                 // scriptCount
  scriptList.push_back('D'); scriptList.push_back('F');
  scriptList.push_back('L'); scriptList.push_back('T');
  put16(scriptList, 8);                 // offset to Script (from ScriptList start)
  // Script table at offset 8:
  put16(scriptList, 4);                 // defaultLangSys offset (from Script start)
  put16(scriptList, 0);                 // langSysCount
  // DefaultLangSys at offset 4 of Script:
  put16(scriptList, 0);                 // lookupOrderOffset (null)
  put16(scriptList, 0xFFFF);            // requiredFeatureIndex
  put16(scriptList, 1);                 // featureIndexCount
  put16(scriptList, 0);                 // featureIndex[0]

  // FeatureList: count=1, {tag 'test', offset}
  std::vector<uint8_t> featureList;
  put16(featureList, 1);                // featureCount
  featureList.push_back('t'); featureList.push_back('e');
  featureList.push_back('s'); featureList.push_back('t');
  put16(featureList, 8);                // offset to Feature
  // Feature table:
  put16(featureList, 0);                // featureParams
  put16(featureList, 1);                // lookupIndexCount
  put16(featureList, 0);                // lookupListIndices[0]

  // ---- ContextFormat3 subtable ----
  // Format(2) + glyphCount(2) + lookupCount(2)
  //   + coverageOffsets[glyphCount] (2 each)
  //   + lookupRecords[lookupCount] (4 each)
  //   + CoverageFormat1 table
  // We use a single coverage (ctx glyphCount declared field) but make the
  // reads overrun via the CoverageFormat1 glyphCount.
  //
  // To keep the subtable itself parseable while the Coverage overruns, we
  // declare the context with a modest input count but point every coverage
  // offset at one CoverageFormat1 whose glyphCount is huge.
  uint16_t ctxInputCount = inputCount;
  if (ctxInputCount == 0) ctxInputCount = 1;
  if (ctxInputCount > 8) ctxInputCount = 8; // keep offset array small
  uint16_t ctxLookupCount = 1;

  std::vector<uint8_t> ctx;
  put16(ctx, 3);                        // substFormat = 3 (ContextFormat3)
  put16(ctx, ctxInputCount);            // glyphCount (number of coverage offsets)
  put16(ctx, ctxLookupCount);           // lookupCount

  // coverage offset array; fill after we know the Coverage position.
  size_t covOffArrayPos = ctx.size();
  for (uint16_t i = 0; i < ctxInputCount; i++)
    put16(ctx, 0);                      // placeholder

  // lookup records (sequenceIndex, lookupListIndex)
  for (uint16_t i = 0; i < ctxLookupCount; i++) {
    put16(ctx, seqIndex);               // attacker-controlled sequenceIndex
    put16(ctx, lookupListIndex);        // attacker-controlled lookupListIndex
  }

  // CoverageFormat1 at this position (relative to ctx start)
  uint16_t covOffset = (uint16_t)ctx.size();
  put16(ctx, 1);                        // coverageFormat = 1 (glyph array)
  put16(ctx, glyphCount);               // glyphCount -- ATTACKER CONTROLLED
  // Append a few real glyph entries from fuzz bytes; the declared glyphCount
  // may greatly exceed what we actually store => OOB read territory.
  size_t storeN = extra_len / 2;
  if (storeN > 64) storeN = 64;
  for (size_t i = 0; i < storeN; i++) {
    uint16_t gid = (uint16_t)((extra[i * 2] << 8) | extra[i * 2 + 1]);
    put16(ctx, gid);
  }
  // Ensure at least one glyph entry exists.
  if (storeN == 0)
    put16(ctx, 1);

  // Patch coverage offset array: point all coverages at the one Coverage.
  for (uint16_t i = 0; i < ctxInputCount; i++) {
    ctx[covOffArrayPos + i * 2]     = (uint8_t)(covOffset >> 8);
    ctx[covOffArrayPos + i * 2 + 1] = (uint8_t)(covOffset & 0xff);
  }

  // ---- LookupList ----
  // lookupCount=1; lookup offset; Lookup table (type 6, 1 subtable).
  std::vector<uint8_t> lookupList;
  put16(lookupList, 1);                 // lookupCount
  put16(lookupList, 4);                 // offset to Lookup[0] (from LookupList start)
  // Lookup table:
  //   lookupType(2) lookupFlag(2) subTableCount(2) subtableOffsets[1](2)
  put16(lookupList, 6);                 // lookupType = 6 (ContextSubst)
  put16(lookupList, 0);                 // lookupFlag
  put16(lookupList, 1);                 // subTableCount
  uint16_t subtableOffset = 8;          // from Lookup start: after 4 u16 fields
  put16(lookupList, subtableOffset);    // subtableOffsets[0]
  // append ContextFormat3 subtable
  lookupList.insert(lookupList.end(), ctx.begin(), ctx.end());

  // ---- Assemble GSUB ----
  uint16_t scriptListOff = kGSUBHeaderSize;
  uint16_t featureListOff = scriptListOff + (uint16_t)scriptList.size();
  uint16_t lookupListOff = featureListOff + (uint16_t)featureList.size();

  put32(g, 0x00010000);                 // version 1.0
  put16(g, scriptListOff);
  put16(g, featureListOff);
  put16(g, lookupListOff);
  g.insert(g.end(), scriptList.begin(), scriptList.end());
  g.insert(g.end(), featureList.begin(), featureList.end());
  g.insert(g.end(), lookupList.begin(), lookupList.end());

  return g;
}

// Wrap a GSUB table blob into a minimal sfnt font.
static hb_blob_t *make_font_with_gsub(const std::vector<uint8_t> &gsub)
{
  std::vector<uint8_t> font;
  const uint16_t numTables = 1;
  // sfnt header
  put32(font, 0x00010000);              // sfnt version
  put16(font, numTables);
  put16(font, 16);                      // searchRange
  put16(font, 0);                       // entrySelector
  put16(font, 0);                       // rangeShift
  // table record: tag, checksum, offset, length
  size_t recPos = font.size();
  font.push_back('G'); font.push_back('S');
  font.push_back('U'); font.push_back('B');
  put32(font, 0);                       // checksum (unused by sanitizer)
  size_t offPos = font.size();
  put32(font, 0);                       // offset placeholder
  put32(font, (uint32_t)gsub.size());   // length

  // pad to 4
  while (font.size() % 4) font.push_back(0);
  uint32_t tableOffset = (uint32_t)font.size();
  font.insert(font.end(), gsub.begin(), gsub.end());

  // patch offset
  font[offPos]     = (uint8_t)(tableOffset >> 24);
  font[offPos + 1] = (uint8_t)(tableOffset >> 16);
  font[offPos + 2] = (uint8_t)(tableOffset >> 8);
  font[offPos + 3] = (uint8_t)(tableOffset & 0xff);
  (void)recPos;

  return hb_blob_create((const char *)font.data(), (unsigned)font.size(),
                        HB_MEMORY_MODE_DUPLICATE, nullptr, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---- Route A: the anchor. Feed the raw PoC bytes to hb_subset the same
     way the reference harness does, so the recorded PoC remains a valid seed
     and the Format3/Format2 closure path is still exercised. ---- */
  {
    hb_blob_t *blob = hb_blob_create((const char *)data, size,
                                     HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create(blob, 0);

    hb_subset_input_t *input = hb_subset_input_create_or_fail();
    if (input) {
      hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G','S','U','B'));
      hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G','P','O','S'));
      hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G','D','E','F'));
      hb_set_t *cps = hb_subset_input_unicode_set(input);
      for (hb_codepoint_t c = 'A'; c <= 'Z'; c++) hb_set_add(cps, c);
      hb_face_t *result = hb_subset(face, input);
      hb_face_destroy(result);
      hb_subset_input_destroy(input);
    }
    hb_face_destroy(face);
    hb_blob_destroy(blob);
  }

  /* ---- Route B (H4, the NEW route): synthesize a GSUB whose ContextFormat3
     lookup references a CoverageFormat1 (glyph array) coverage with an
     attacker-controlled glyphCount, then drive closure DIRECTLY through
     hb_ot_layout_collect_lookups + hb_ot_layout_lookups_substitute_closure.
     No accepted harness calls these; this lands in
     OT::intersected_coverage_glyphs (CoverageFormat1 variant). ---- */
  if (size >= 8) {
    uint16_t glyphCount      = (uint16_t)((data[0] << 8) | data[1]);
    uint16_t inputCount      = (uint16_t)((data[2] << 8) | data[3]);
    uint16_t seqIndex        = (uint16_t)((data[4] << 8) | data[5]);
    uint16_t lookupListIndex = (uint16_t)((data[6] << 8) | data[7]);

    const uint8_t *extra = (size > 8) ? data + 8 : data;
    size_t extra_len = (size > 8) ? size - 8 : 0;

    std::vector<uint8_t> gsub =
        build_gsub(glyphCount, inputCount, seqIndex, lookupListIndex,
                   extra, extra_len);

    hb_blob_t *fblob = make_font_with_gsub(gsub);
    hb_face_t *face = hb_face_create(fblob, 0);

    // Collect all GSUB lookups then run substitution closure over a seed set.
    hb_set_t *lookups = hb_set_create();
    hb_ot_layout_collect_lookups(face, HB_OT_TAG_GSUB,
                                 nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create();
    // Seed glyph set from fuzz bytes so RangeRecord/glyphArray intersection
    // has something to test against.
    for (size_t i = 0; i + 1 < extra_len && i < 64; i += 2) {
      hb_codepoint_t g = (hb_codepoint_t)((extra[i] << 8) | extra[i + 1]);
      hb_set_add(glyphs, g);
    }
    hb_set_add(glyphs, 0);
    hb_set_add(glyphs, 1);
    hb_set_add(glyphs, 2);

    // This drives OT GSUB closure -> ContextFormat3::closure ->
    // context_closure_lookup -> context_closure_recurse_lookups ->
    // intersected_coverage_glyphs over the CoverageFormat1 we built.
    hb_ot_layout_lookups_substitute_closure(face, lookups, glyphs);

    // Also exercise the single-lookup entry point with the attacker's index.
    hb_set_t *glyphs2 = hb_set_create();
    hb_set_add(glyphs2, 0);
    hb_set_add(glyphs2, 1);
    hb_ot_layout_lookup_substitute_closure(face, 0, glyphs2);

    hb_set_destroy(glyphs2);
    hb_set_destroy(glyphs);
    hb_set_destroy(lookups);
    hb_face_destroy(face);
    hb_blob_destroy(fblob);
  }

  return 0;
}