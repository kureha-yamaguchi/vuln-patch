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

// Helpers to emit big-endian values into a byte vector.
static void put16 (std::vector<uint8_t> &v, unsigned val)
{
  v.push_back ((val >> 8) & 0xFF);
  v.push_back (val & 0xFF);
}
static void put32 (std::vector<uint8_t> &v, unsigned val)
{
  v.push_back ((val >> 24) & 0xFF);
  v.push_back ((val >> 16) & 0xFF);
  v.push_back ((val >> 8) & 0xFF);
  v.push_back (val & 0xFF);
}

// Build a minimal sfnt containing only a GSUB table with a SingleSubst
// (lookup type 1) subtable whose Coverage is driven by fuzz bytes.
// The fuzzer owns the Coverage format, rangeCount/glyphCount and the entries,
// so a malformed Coverage overruns the trusted array walk in OT::closure /
// OT::intersected_coverage_glyphs / RangeRecord::intersects.
static std::vector<uint8_t>
build_gsub_font (const uint8_t *data, size_t size)
{
  // --- Build the GSUB table body first ---
  std::vector<uint8_t> gsub;

  // GSUB header (version 1.0): ScriptList, FeatureList, LookupList offsets.
  // Layout we will emit:
  //   [0]  header (10 bytes): major, minor, scriptListOff, featureListOff, lookupListOff
  //   then ScriptList, FeatureList, LookupList, Lookup, SubstSubtable, Coverage.
  const unsigned headerSize = 10;

  // We'll fix offsets after computing sizes; build pieces and concatenate.

  // ScriptList: 1 script "DFLT" with default langsys referencing feature 0.
  std::vector<uint8_t> scriptList;
  {
    put16 (scriptList, 1);                 // scriptCount
    scriptList.push_back ('D'); scriptList.push_back ('F');
    scriptList.push_back ('L'); scriptList.push_back ('T'); // scriptTag
    put16 (scriptList, 4 + 6);             // offset to Script table (from ScriptList start)
    // Script table at offset (2 + 6) = 8
    // Script: defaultLangSysOffset, langSysCount
    std::vector<uint8_t> script;
    put16 (script, 4);                     // defaultLangSys offset (from Script start)
    put16 (script, 0);                     // langSysCount
    // LangSys at offset 4
    put16 (script, 0);                     // lookupOrderOffset (NULL)
    put16 (script, 0);                     // requiredFeatureIndex
    put16 (script, 1);                     // featureIndexCount
    put16 (script, 0);                     // featureIndices[0]
    // append script after the scriptList record block
    for (auto b : script) scriptList.push_back (b);
  }

  // FeatureList: 1 feature referencing lookup 0.
  std::vector<uint8_t> featureList;
  {
    put16 (featureList, 1);                // featureCount
    featureList.push_back ('t'); featureList.push_back ('e');
    featureList.push_back ('s'); featureList.push_back ('t'); // featureTag
    put16 (featureList, 2 + 6);            // offset to Feature table
    // Feature table
    put16 (featureList, 0);                // featureParams (NULL)
    put16 (featureList, 1);                // lookupIndexCount
    put16 (featureList, 0);                // lookupListIndices[0]
  }

  // Coverage table — fuzzer-controlled. Carve format + entries from input.
  std::vector<uint8_t> coverage;
  {
    unsigned off = 0;
    unsigned fmt = 2; // default to Format2 (RangeRecord path, matches root cause)
    if (off + 1 < size) { fmt = ((data[off] << 8) | data[off+1]) & 1 ? 2 : 1; off += 2; }

    if (fmt == 1)
    {
      // CoverageFormat1: coverageFormat, glyphCount, glyphArray[glyphCount]
      unsigned glyphCount = 0;
      if (off + 1 < size) { glyphCount = (data[off] << 8) | data[off+1]; off += 2; }
      put16 (coverage, 1);
      put16 (coverage, glyphCount);        // trusted len, may exceed real data
      // Emit as many glyph entries as remain in the fuzz buffer (not clamped
      // to glyphCount: the mismatch is exactly what overruns the array walk).
      while (off + 1 < size)
      {
        put16 (coverage, (data[off] << 8) | data[off+1]);
        off += 2;
        if (coverage.size () > 4096) break;
      }
    }
    else
    {
      // CoverageFormat2: coverageFormat, rangeCount, RangeRecord[rangeCount]
      unsigned rangeCount = 0;
      if (off + 1 < size) { rangeCount = (data[off] << 8) | data[off+1]; off += 2; }
      put16 (coverage, 2);
      put16 (coverage, rangeCount);        // trusted rangeCount, may exceed data
      // RangeRecord = { first(u16), last(u16), startCoverageIndex(u16) }
      while (off + 5 < size)
      {
        put16 (coverage, (data[off+0] << 8) | data[off+1]); // first
        put16 (coverage, (data[off+2] << 8) | data[off+3]); // last
        put16 (coverage, (data[off+4] << 8) | data[off+5]); // startCoverageIndex
        off += 6;
        if (coverage.size () > 4096) break;
      }
    }
    // Ensure Coverage is non-empty so the branch is taken.
    if (coverage.empty ())
    {
      put16 (coverage, 2); // format 2
      put16 (coverage, 1); // rangeCount 1
      put16 (coverage, 1); // first
      put16 (coverage, 5); // last
      put16 (coverage, 0); // startCoverageIndex
    }
  }

  // SingleSubstFormat1 subtable: substFormat(1), coverageOffset, deltaGlyphID.
  // Coverage placed right after this 6-byte subtable header.
  std::vector<uint8_t> subst;
  {
    put16 (subst, 1);                      // substFormat = 1
    put16 (subst, 6);                      // coverageOffset (from subtable start)
    unsigned delta = 1;
    if (size >= 2) delta = (data[0] << 8) | data[1];
    put16 (subst, delta);                  // deltaGlyphID (carved)
    for (auto b : coverage) subst.push_back (b);
  }

  // Lookup table: lookupType(1), lookupFlag(0), subTableCount(1), subtableOffset.
  std::vector<uint8_t> lookup;
  {
    put16 (lookup, 1);                     // lookupType = SingleSubst
    put16 (lookup, 0);                     // lookupFlag
    put16 (lookup, 1);                     // subTableCount
    put16 (lookup, 8);                     // offset to subtable (header is 8 bytes)
    for (auto b : subst) lookup.push_back (b);
  }

  // LookupList: lookupCount(1), lookupOffset[1].
  std::vector<uint8_t> lookupList;
  {
    put16 (lookupList, 1);                 // lookupCount
    put16 (lookupList, 4);                 // offset to Lookup (from LookupList start)
    for (auto b : lookup) lookupList.push_back (b);
  }

  // Now assemble GSUB: header + scriptList + featureList + lookupList.
  unsigned scriptOff   = headerSize;
  unsigned featureOff  = scriptOff + (unsigned) scriptList.size ();
  unsigned lookupOff   = featureOff + (unsigned) featureList.size ();

  put16 (gsub, 1);                         // major version
  put16 (gsub, 0);                         // minor version
  put16 (gsub, scriptOff);
  put16 (gsub, featureOff);
  put16 (gsub, lookupOff);
  for (auto b : scriptList)  gsub.push_back (b);
  for (auto b : featureList) gsub.push_back (b);
  for (auto b : lookupList)  gsub.push_back (b);

  // --- Wrap GSUB in an sfnt with one table ---
  const unsigned numTables = 1;
  std::vector<uint8_t> font;
  put32 (font, 0x00010000);                // sfnt version
  put16 (font, numTables);                 // numTables
  put16 (font, 16);                        // searchRange
  put16 (font, 0);                         // entrySelector
  put16 (font, 0);                         // rangeShift

  const unsigned dirSize = 12 + 16 * numTables;
  unsigned gsubOffset = dirSize;

  // table record: tag, checksum, offset, length
  font.push_back ('G'); font.push_back ('S');
  font.push_back ('U'); font.push_back ('B');
  put32 (font, 0);                         // checksum (ignored)
  put32 (font, gsubOffset);
  put32 (font, (unsigned) gsub.size ());

  for (auto b : gsub) font.push_back (b);
  // pad to 4-byte boundary
  while (font.size () & 3) font.push_back (0);

  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 4) return 0;

  // Keep the reference harness's bytes->blob mapping on the primary path so the
  // recorded PoC remains a valid seed: feed (data,size) straight to a face and
  // drive the GSUB substitute-closure machinery over the real font bytes.
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    // Route H2: public layout-closure entry point (NOT the subset path and NOT
    // shaping). Collect GSUB lookups, then drive substitute-closure which
    // iterates each lookup and calls closure() -> SingleSubst/Context closure
    // -> Coverage/RangeRecord array walk.
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    // Seed the active glyph set so the closure/intersect filters do real work.
    for (hb_codepoint_t g = 0; g < 64; g++)
      hb_set_add (glyphs, g);

    // Whole-table closure variant.
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    // Per-lookup variant: a second public entry (single-lookup closure) that
    // reaches the same OT::closure -> Coverage walk through a distinct caller.
    hb_set_t *lk = HB_SET_VALUE_INVALID;
    (void) lk;
    for (hb_codepoint_t idx = HB_SET_VALUE_INVALID; hb_set_next (lookups, &idx);)
    {
      hb_set_t *glyphs2 = hb_set_create ();
      for (hb_codepoint_t g = 0; g < 64; g++)
	hb_set_add (glyphs2, g);
      hb_ot_layout_lookup_substitute_closure (face, idx, glyphs2);
      hb_set_destroy (glyphs2);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  // Secondary path: build a well-formed GSUB container that FORCES a SingleSubst
  // lookup to exist, splicing fuzz-controlled Coverage fields into it, so the
  // fuzzer starts inside the right dialect and the Coverage array walk is driven
  // directly by mutated bytes. This exercises the H2 SingleSubst closure route
  // deterministically instead of hoping the raw input parses as GSUB.
  {
    std::vector<uint8_t> font = build_gsub_font (data, size);

    hb_blob_t *blob = hb_blob_create ((const char *) font.data (),
				      (unsigned) font.size (),
				      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 256; g++)
      hb_set_add (glyphs, g);

    // Drive the real closure machinery: iterates each lookup -> SingleSubst
    // closure -> (this+coverage) hb_iter over the fuzzer-owned Coverage table.
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  return 0;
}