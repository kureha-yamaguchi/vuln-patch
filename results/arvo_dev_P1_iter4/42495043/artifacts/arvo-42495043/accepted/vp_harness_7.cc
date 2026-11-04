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

/* ---------------------------------------------------------------------------
 * H5: OT::ChainContextFormat3::closure sibling chain-context path.
 *
 * We synthesise an sfnt that contains a GSUB table whose single lookup is of
 * type 6 (ChainContext) format 3, referencing a CoverageFormat2 coverage.
 * The CoverageFormat2 RangeRecord count and the RangeRecord first/last fields
 * are carved directly from the fuzz bytes (unclamped), so the fuzzer can drive
 * RangeRecord::intersects to read past the sanitized blob through the parallel
 * chain-context closure machinery (chain_context_closure_lookup ->
 * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
 * RangeRecord::intersects), a format not exercised by the Format3 Context PoC.
 *
 * We drive the whole thing through hb_subset (the subset-plan closure path),
 * which is the public entry point that reaches _gsub_closure_glyphs_lookups_
 * features -> hb_ot_layout_lookups_substitute_closure -> closure dispatch.
 * ------------------------------------------------------------------------- */

namespace {

struct Buf {
  std::vector<uint8_t> v;
  unsigned size () const { return (unsigned) v.size (); }
  void u8  (uint8_t x)  { v.push_back (x); }
  void u16 (uint16_t x) { v.push_back ((uint8_t) (x >> 8)); v.push_back ((uint8_t) (x & 0xFF)); }
  void u32 (uint32_t x) { u16 ((uint16_t) (x >> 16)); u16 ((uint16_t) (x & 0xFFFF)); }
  void raw (const uint8_t *p, unsigned n) { v.insert (v.end (), p, p + n); }
  void set16 (unsigned off, uint16_t x) {
    if (off + 1 < v.size ()) { v[off] = (uint8_t) (x >> 8); v[off + 1] = (uint8_t) (x & 0xFF); }
  }
};

static uint16_t rd16 (const uint8_t *d, size_t size, size_t off) {
  if (off + 1 >= size) return 0;
  return (uint16_t) ((d[off] << 8) | d[off + 1]);
}

/* Build a GSUB table with one lookup type 6 format 3 referencing a Format2
 * coverage whose RangeRecord array is fuzzer-controlled. */
static std::vector<uint8_t> build_gsub (const uint8_t *d, size_t size) {
  /* carve controlling fields */
  uint16_t rangeCount = rd16 (d, size, 0);   /* CoverageFormat2 rangeRecord.len */
  uint16_t r_first    = rd16 (d, size, 2);
  uint16_t r_last     = rd16 (d, size, 4);
  uint16_t r_startcov = rd16 (d, size, 6);
  uint16_t lookupCount = rd16 (d, size, 8);  /* chain subtable lookupCount */
  uint16_t seqIndex    = rd16 (d, size, 10);
  uint16_t lookupListIndex = rd16 (d, size, 12);

  Buf g;

  /* ---- GSUB header (version 1.0) ---- */
  g.u16 (1); g.u16 (0);          /* majorVersion, minorVersion */
  unsigned offScriptListPos   = g.size (); g.u16 (0);  /* scriptListOffset   */
  unsigned offFeatureListPos  = g.size (); g.u16 (0);  /* featureListOffset  */
  unsigned offLookupListPos   = g.size (); g.u16 (0);  /* lookupListOffset   */

  /* ---- ScriptList (empty) ---- */
  unsigned scriptListOff = g.size ();
  g.u16 (0);  /* scriptCount = 0 */

  /* ---- FeatureList (empty) ---- */
  unsigned featureListOff = g.size ();
  g.u16 (0);  /* featureCount = 0 */

  /* ---- LookupList ---- */
  unsigned lookupListOff = g.size ();
  g.u16 (1);  /* lookupCount = 1 */
  unsigned lookupOffPos = g.size (); g.u16 (0);  /* offset to Lookup[0] */

  /* ---- Lookup[0] : type 6 (ChainContext) ---- */
  unsigned lookupOff = g.size ();
  g.set16 (lookupOffPos, (uint16_t) (lookupOff - lookupListOff));
  g.u16 (6);  /* lookupType = ChainContext */
  g.u16 (0);  /* lookupFlag */
  g.u16 (1);  /* subTableCount = 1 */
  unsigned subOffPos = g.size (); g.u16 (0);  /* offset to subtable */

  /* ---- ChainContextFormat3 subtable ---- */
  unsigned subOff = g.size ();
  g.set16 (subOffPos, (uint16_t) (subOff - lookupOff));
  g.u16 (3);  /* substFormat = 3 */

  /* backtrackGlyphCount = 0 */
  g.u16 (0);
  /* inputGlyphCount = 1, one coverage offset */
  g.u16 (1);
  unsigned inputCovOffPos = g.size (); g.u16 (0);  /* coverage offset (input[0]) */
  /* lookaheadGlyphCount = 0 */
  g.u16 (0);
  /* seqLookupCount (lookupCount) - fuzzer controlled */
  g.u16 (lookupCount);
  /* SequenceLookupRecord[0] : sequenceIndex, lookupListIndex */
  g.u16 (seqIndex);
  g.u16 (lookupListIndex);

  /* ---- CoverageFormat2 referenced by input[0] ---- */
  unsigned covOff = g.size ();
  g.set16 (inputCovOffPos, (uint16_t) (covOff - subOff));
  g.u16 (2);           /* coverageFormat = 2 */
  g.u16 (rangeCount);  /* rangeCount - fuzzer controlled (unclamped) */
  /* Emit a couple of real RangeRecords so there is at least something; the
   * declared rangeCount may exceed what we write (overlong -> OOB read). */
  g.u16 (r_first);
  g.u16 (r_last);
  g.u16 (r_startcov);
  /* a second record of fuzzer-tail bytes if available */
  g.u16 (rd16 (d, size, 14));
  g.u16 (rd16 (d, size, 16));
  g.u16 (rd16 (d, size, 18));

  /* patch header offsets */
  g.set16 (offScriptListPos,  (uint16_t) scriptListOff);
  g.set16 (offFeatureListPos, (uint16_t) featureListOff);
  g.set16 (offLookupListPos,  (uint16_t) lookupListOff);

  return g.v;
}

/* Minimal maxp so num_glyphs is sane. */
static std::vector<uint8_t> build_maxp () {
  Buf b;
  b.u32 (0x00005000);  /* version 0.5 */
  b.u16 (256);         /* numGlyphs */
  return b.v;
}

/* Minimal cmap (format 4, mapping nothing meaningful but valid enough). */
static std::vector<uint8_t> build_cmap () {
  Buf b;
  b.u16 (0);  /* version */
  b.u16 (1);  /* numTables */
  b.u16 (3); b.u16 (1);         /* platformID, encodingID */
  b.u32 (12);                   /* offset to subtable */
  /* subtable format 4 */
  b.u16 (4);   /* format */
  b.u16 (24);  /* length */
  b.u16 (0);   /* language */
  b.u16 (2);   /* segCountX2 */
  b.u16 (2);   /* searchRange */
  b.u16 (0);   /* entrySelector */
  b.u16 (0);   /* rangeShift */
  b.u16 (0xFFFF); /* endCode[0] */
  b.u16 (0);      /* reservedPad */
  b.u16 (0xFFFF); /* startCode[0] */
  b.u16 (1);      /* idDelta[0] */
  b.u16 (0);      /* idRangeOffset[0] */
  return b.v;
}

/* Assemble an sfnt with the given tables. */
static std::vector<uint8_t> build_sfnt (const uint8_t *d, size_t size) {
  std::vector<uint8_t> gsub = build_gsub (d, size);
  std::vector<uint8_t> maxp = build_maxp ();
  std::vector<uint8_t> cmap = build_cmap ();

  struct Tab { char tag[4]; const std::vector<uint8_t> *buf; };
  Tab tabs[3];
  memcpy (tabs[0].tag, "GSUB", 4); tabs[0].buf = &gsub;
  memcpy (tabs[1].tag, "cmap", 4); tabs[1].buf = &cmap;
  memcpy (tabs[2].tag, "maxp", 4); tabs[2].buf = &maxp;
  const unsigned numTables = 3;

  Buf out;
  out.u32 (0x00010000);   /* sfnt version */
  out.u16 (numTables);
  out.u16 (0); out.u16 (0); out.u16 (0);  /* searchRange, entrySel, rangeShift */

  unsigned dirOff = out.size ();
  /* reserve directory */
  for (unsigned i = 0; i < numTables; i++) {
    out.u32 (0);  /* tag */
    out.u32 (0);  /* checksum */
    out.u32 (0);  /* offset */
    out.u32 (0);  /* length */
  }

  unsigned recOff = dirOff;
  for (unsigned i = 0; i < numTables; i++) {
    /* align to 4 */
    while (out.size () & 3) out.u8 (0);
    unsigned tabOff = out.size ();
    out.raw (tabs[i].buf->data (), (unsigned) tabs[i].buf->size ());
    unsigned tabLen = (unsigned) tabs[i].buf->size ();

    out.v[recOff + 0] = (uint8_t) tabs[i].tag[0];
    out.v[recOff + 1] = (uint8_t) tabs[i].tag[1];
    out.v[recOff + 2] = (uint8_t) tabs[i].tag[2];
    out.v[recOff + 3] = (uint8_t) tabs[i].tag[3];
    out.set16 (recOff + 8,  (uint16_t) (tabOff >> 16));
    out.set16 (recOff + 10, (uint16_t) (tabOff & 0xFFFF));
    out.set16 (recOff + 12, (uint16_t) (tabLen >> 16));
    out.set16 (recOff + 14, (uint16_t) (tabLen & 0xFFFF));
    recOff += 16;
  }

  return out.v;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 24) return 0;

  /* ----------------------------------------------------------------------
   * Route A (ANCHOR): feed the raw fuzz bytes straight into the face, the
   * same bytes-to-API mapping as the reference harness, so the recorded PoC
   * remains a valid seed and drives the subset closure path.
   * -------------------------------------------------------------------- */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      /* keep layout tables so GSUB closure runs */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++) hb_set_add (codepoints, cp);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* ----------------------------------------------------------------------
   * Route B (EXPLORE / H5): synthesise a chain-context (type 6) format 3
   * GSUB whose CoverageFormat2 rangeRecord count/first/last are carved from
   * the fuzz bytes (unclamped), and drive it through hb_subset so the
   * chain-context closure machinery reads the RangeRecord array.
   * -------------------------------------------------------------------- */
  {
    std::vector<uint8_t> sfnt = build_sfnt (data, size);

    hb_blob_t *blob = hb_blob_create ((const char *) sfnt.data (),
                                      (unsigned) sfnt.size (),
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      hb_set_t *glyphs = hb_subset_input_glyph_set (input);
      for (hb_codepoint_t cp = 0; cp < 64; cp++) hb_set_add (codepoints, cp);
      for (hb_codepoint_t gid = 0; gid < 64; gid++) hb_set_add (glyphs, gid);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  return 0;
}