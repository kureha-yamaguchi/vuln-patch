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

/* Helpers to emit big-endian values into a byte vector. */
static void put16 (std::vector<uint8_t> &v, unsigned off, uint16_t val)
{
  if (off + 2 > v.size ()) v.resize (off + 2, 0);
  v[off]     = (uint8_t) (val >> 8);
  v[off + 1] = (uint8_t) (val & 0xff);
}
static void put32 (std::vector<uint8_t> &v, unsigned off, uint32_t val)
{
  if (off + 4 > v.size ()) v.resize (off + 4, 0);
  v[off]     = (uint8_t) (val >> 24);
  v[off + 1] = (uint8_t) (val >> 16);
  v[off + 2] = (uint8_t) (val >> 8);
  v[off + 3] = (uint8_t) (val & 0xff);
}

/*
 * Build a minimal sfnt containing a single GSUB table whose lookup is a
 * ContextFormat3 that references a Coverage table in CoverageFormat1 with an
 * attacker-controlled (oversized) glyphCount and short backing bytes.
 *
 * This drives OT::intersected_coverage_glyphs down the CoverageFormat1 branch
 * (H1), which reads glyphArray[i] with count = glyphArray.len trusted from the
 * file -- the same unbounded-array assumption as the Format2 RangeRecord loop
 * the recorded PoC hit, but through a different format branch.
 */
static std::vector<uint8_t>
build_gsub_font (const uint8_t *data, size_t size,
		 uint16_t glyphCount, uint16_t coverageCount,
		 uint16_t lookupCount, uint16_t seqIndex,
		 uint16_t lookupListIndex,
		 const uint8_t *tail, size_t tailLen)
{
  /* ----- Build the GSUB table body ----- */
  std::vector<uint8_t> gsub;

  /* GSUB header (version 1.0) */
  put16 (gsub, 0, 1);   /* majorVersion */
  put16 (gsub, 2, 0);   /* minorVersion */
  put16 (gsub, 4, 10);  /* ScriptList offset */
  put16 (gsub, 6, 0);   /* FeatureList offset (we set below) */
  put16 (gsub, 8, 0);   /* LookupList offset (we set below) */

  /* ScriptList at offset 10: one script 'DFLT' with a default langsys. */
  unsigned scriptListOff = 10;
  put16 (gsub, scriptListOff + 0, 1); /* scriptCount */
  gsub.resize (scriptListOff + 2 + 6, 0);
  gsub[scriptListOff + 2] = 'D';
  gsub[scriptListOff + 3] = 'F';
  gsub[scriptListOff + 4] = 'L';
  gsub[scriptListOff + 5] = 'T';
  put16 (gsub, scriptListOff + 6, 8); /* offset to Script from ScriptList */

  unsigned scriptOff = scriptListOff + 8;
  put16 (gsub, scriptOff + 0, 4); /* defaultLangSys offset */
  put16 (gsub, scriptOff + 2, 0); /* langSysCount */

  unsigned langSysOff = scriptOff + 4;
  put16 (gsub, langSysOff + 0, 0);      /* lookupOrderOffset */
  put16 (gsub, langSysOff + 2, 0xFFFF); /* requiredFeatureIndex */
  put16 (gsub, langSysOff + 4, 1);      /* featureIndexCount */
  put16 (gsub, langSysOff + 6, 0);      /* featureIndices[0] */

  /* FeatureList */
  unsigned featureListOff = langSysOff + 8;
  put16 (gsub, 6, featureListOff); /* patch header */
  put16 (gsub, featureListOff + 0, 1); /* featureCount */
  gsub.resize (featureListOff + 2 + 6, 0);
  gsub[featureListOff + 2] = 'l';
  gsub[featureListOff + 3] = 'i';
  gsub[featureListOff + 4] = 'g';
  gsub[featureListOff + 5] = 'a';
  put16 (gsub, featureListOff + 6, 8); /* Feature offset */

  unsigned featureOff = featureListOff + 8;
  put16 (gsub, featureOff + 0, 0); /* featureParamsOffset */
  put16 (gsub, featureOff + 2, 1); /* lookupIndexCount */
  put16 (gsub, featureOff + 4, 0); /* lookupListIndices[0] */

  /* LookupList */
  unsigned lookupListOff = featureOff + 6;
  put16 (gsub, 8, lookupListOff); /* patch header */
  put16 (gsub, lookupListOff + 0, 1); /* lookupCount */
  put16 (gsub, lookupListOff + 2, 4); /* lookup[0] offset from LookupList */

  unsigned lookupOff = lookupListOff + 4;
  put16 (gsub, lookupOff + 0, 5); /* lookupType = 5 (Contextual) */
  put16 (gsub, lookupOff + 2, 0); /* lookupFlag */
  put16 (gsub, lookupOff + 4, 1); /* subTableCount */
  put16 (gsub, lookupOff + 6, 8); /* subtable[0] offset from lookup */

  /* ContextFormat3 subtable. Layout:
   *   uint16 format = 3
   *   uint16 glyphCount (= coverageCount, number of coverage offsets)
   *   uint16 lookupCount
   *   Offset16 coverageOffsets[glyphCount]  (from start of subtable)
   *   LookupRecord lookupRecords[lookupCount] { uint16 seqIndex; uint16 lookupListIndex; }
   */
  unsigned subOff = lookupOff + 8;

  /* We'll place one coverage table and reference it from each coverage offset. */
  unsigned covCount = coverageCount ? coverageCount : 1;
  if (covCount > 64) covCount = 64; /* keep container sane */
  unsigned lrCount = lookupCount ? lookupCount : 1;
  if (lrCount > 64) lrCount = 64;

  put16 (gsub, subOff + 0, 3);        /* format */
  put16 (gsub, subOff + 2, covCount); /* glyphCount (coverage count) */
  put16 (gsub, subOff + 4, lrCount);  /* lookupCount */

  unsigned covOffArray = subOff + 6;
  gsub.resize (covOffArray + 2 * covCount, 0);

  unsigned lrArray = covOffArray + 2 * covCount;
  gsub.resize (lrArray + 4 * lrCount, 0);
  for (unsigned i = 0; i < lrCount; i++)
  {
    put16 (gsub, lrArray + 4 * i + 0, seqIndex);        /* sequenceIndex */
    put16 (gsub, lrArray + 4 * i + 2, lookupListIndex); /* lookupListIndex */
  }

  /* CoverageFormat1 table placed right after the lookup records.
   *   uint16 coverageFormat = 1
   *   uint16 glyphCount  (ATTACKER-CONTROLLED, can exceed backing bytes)
   *   uint16 glyphArray[glyphCount]  (we only emit a few real entries)
   */
  unsigned covOff = gsub.size ();
  /* Point every coverage offset at this one coverage table. */
  for (unsigned i = 0; i < covCount; i++)
    put16 (gsub, covOffArray + 2 * i, (uint16_t) (covOff - subOff));

  put16 (gsub, covOff + 0, 1);          /* coverageFormat = 1 */
  put16 (gsub, covOff + 2, glyphCount); /* glyphCount -- oversized on purpose */

  /* Emit only a small amount of actual glyphArray backing, taken from the
   * fuzz tail if available, so glyphArray.len (trusted) >> real bytes. */
  unsigned glyphArrOff = covOff + 4;
  unsigned emitEntries = 4;
  for (unsigned i = 0; i < emitEntries; i++)
  {
    uint16_t g = 1;
    if (tail && tailLen >= (size_t) (2 * i + 2))
      g = (uint16_t) ((tail[2 * i] << 8) | tail[2 * i + 1]);
    else if (data && size >= (size_t) (2 * i + 2))
      g = (uint16_t) ((data[2 * i] << 8) | data[2 * i + 1]);
    put16 (gsub, glyphArrOff + 2 * i, g);
  }

  /* ----- Wrap GSUB into an sfnt ----- */
  unsigned numTables = 1;
  std::vector<uint8_t> font;
  unsigned headerLen = 12 + 16 * numTables;
  font.resize (headerLen, 0);

  put32 (font, 0, 0x00010000);  /* sfnt version */
  put16 (font, 4, numTables);
  put16 (font, 6, 16);          /* searchRange */
  put16 (font, 8, 0);           /* entrySelector */
  put16 (font, 10, 0);          /* rangeShift */

  /* Table record for GSUB. */
  unsigned recOff = 12;
  font[recOff + 0] = 'G';
  font[recOff + 1] = 'S';
  font[recOff + 2] = 'U';
  font[recOff + 3] = 'B';
  put32 (font, recOff + 4, 0);                  /* checksum */
  unsigned gsubDataOff = headerLen;
  put32 (font, recOff + 8, gsubDataOff);        /* offset */
  put32 (font, recOff + 12, (uint32_t) gsub.size ()); /* length */

  /* Append GSUB data. */
  font.insert (font.end (), gsub.begin (), gsub.end ());

  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---------------------------------------------------------------------
   * Carve controlling fields from the fuzz input. We give libFuzzer the
   * full range of glyphCount etc. -- no clamping of the oversized value,
   * which is the whole point (H1: CoverageFormat1 glyphCount trusted).
   * ------------------------------------------------------------------- */
  uint16_t glyphCount      = 0xFFFF; /* default: wildly oversized */
  uint16_t coverageCount   = 1;
  uint16_t lookupCount     = 1;
  uint16_t seqIndex        = 0;
  uint16_t lookupListIndex = 0;

  const uint8_t *tail = nullptr;
  size_t tailLen = 0;

  if (size >= 10)
  {
    glyphCount      = (uint16_t) ((data[0] << 8) | data[1]);
    coverageCount   = (uint16_t) ((data[2] << 8) | data[3]);
    lookupCount     = (uint16_t) ((data[4] << 8) | data[5]);
    seqIndex        = (uint16_t) ((data[6] << 8) | data[7]);
    lookupListIndex = (uint16_t) ((data[8] << 8) | data[9]);
    tail    = data + 10;
    tailLen = size - 10;
  }

  /* Build the synthesized GSUB font in-memory. */
  std::vector<uint8_t> font =
    build_gsub_font (data, size, glyphCount, coverageCount,
		     lookupCount, seqIndex, lookupListIndex, tail, tailLen);

  hb_blob_t *blob = hb_blob_create ((const char *) font.data (), font.size (),
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Pre-seed a glyph set that will intersect the Coverage entries, forcing
   * the closure to actually walk the glyphArray. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);
  hb_set_add (glyphs, 1);
  hb_set_add (glyphs, 2);
  hb_set_add (glyphs, 3);
  hb_set_add (glyphs, 4);
  /* also add whatever glyph ids the fuzzer put in the coverage array */
  for (unsigned i = 0; i + 1 < tailLen && i < 16; i += 2)
    hb_set_add (glyphs, (uint16_t) ((tail[i] << 8) | tail[i + 1]));

  /* ---------------------------------------------------------------------
   * NEW ROUTE #1: the per-lookup public entry point
   * hb_ot_layout_lookup_substitute_closure. This drives GSUB lookup 0's
   * closure() directly, bypassing hb_subset's plan machinery -- a
   * different public caller into the same Coverage-intersection code.
   * ------------------------------------------------------------------- */
  {
    unsigned lc = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
    unsigned idx = lc ? ((lookupListIndex % (lc ? lc : 1))) : 0;
    hb_ot_layout_lookup_substitute_closure (face, idx, glyphs);
    /* Walk a couple of indices to cover sibling lookup slots too. */
    if (lc > 1)
      hb_ot_layout_lookup_substitute_closure (face, (idx + 1) % lc, glyphs);
  }

  /* ---------------------------------------------------------------------
   * NEW ROUTE #2: the collect-lookups + lookups-substitute-closure pair
   * driven standalone (shaping-adjacent, not the subset plan). This is the
   * same machinery _gsub_closure_glyphs_lookups_features uses but reached
   * through the direct public API without hb_subset.
   * ------------------------------------------------------------------- */
  {
    hb_set_t *lookup_indices = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr,
				  lookup_indices);

    hb_set_t *glyphs2 = hb_set_create ();
    hb_set_union (glyphs2, glyphs);

    /* Drive the full lookup set -- recurses through ContextFormat3 into
     * intersected_coverage_glyphs (CoverageFormat1 branch). */
    hb_ot_layout_lookups_substitute_closure (face, lookup_indices, glyphs2);

    /* And again with lookups==nullptr, which iterates get_lookup_count()
     * (a different internal loop, same closure callees). */
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs2);

    hb_set_destroy (glyphs2);
    hb_set_destroy (lookup_indices);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}