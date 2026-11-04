#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

// H4: reach OT::context_closure_recurse_lookups via a DIFFERENT public entry
// point than the subset/lookups_substitute_closure routes already covered:
//   hb_ot_layout_lookup_substitute_closure (singular, per-lookup).
// We synthesise a GSUB with a ContextFormat3 subtable whose LookupRecord
// sequenceIndex is taken straight from the fuzz input (unclamped) so that the
// off-by-one (seqIndex > inputCount check allows seqIndex == inputCount) can
// feed input[inputCount-1] / the coverage func past bounds.

static inline void put16(unsigned char *p, unsigned v) { p[0]=(v>>8)&0xff; p[1]=v&0xff; }
static inline void put32(unsigned char *p, unsigned v) { p[0]=(v>>24)&0xff; p[1]=(v>>16)&0xff; p[2]=(v>>8)&0xff; p[3]=v&0xff; }

// Build a GSUB table containing one ScriptList/FeatureList/LookupList where the
// single lookup is type 5 (Context) format 3. Returns malloc'd buffer / len.
static unsigned char *build_gsub(unsigned seqIndex, unsigned inputCount,
                                 unsigned covFormat, unsigned rangeOrGlyphCount,
                                 unsigned first, unsigned last, size_t *out_len)
{
  // Layout (offsets relative to GSUB start):
  //   GSUB header (10 bytes): version 1.0, scriptListOff, featureListOff, lookupListOff
  //   ScriptList: count 0
  //   FeatureList: count 0
  //   LookupList: count 1 -> lookup off
  //   Lookup: type 5, flag 0, subTableCount 1, subtable off
  //   ContextFormat3 subtable + coverage tables

  if (inputCount == 0) inputCount = 1;
  if (inputCount > 8) inputCount = 8;      // keep container small
  unsigned glyphCount = inputCount;         // Format3 coverage count == glyphCount
  if (rangeOrGlyphCount > 8) rangeOrGlyphCount = 8;
  if (rangeOrGlyphCount == 0) rangeOrGlyphCount = 1;

  // Sizes
  const unsigned hdr = 10;
  const unsigned scriptList = 2;   // count = 0
  const unsigned featureList = 2;  // count = 0
  const unsigned lookupList = 2 + 2; // count=1 + one offset
  const unsigned lookupTbl = 6 + 2;  // type,flag,subTableCount + 1 offset

  // ContextFormat3: format(2) + glyphCount(2) + lookupCount(2)
  //   + coverageOffsets[glyphCount] (2 each)
  //   + lookupRecords[lookupCount] (4 each: seqIndex(2), lookupListIndex(2))
  const unsigned lookupRecCount = 1;
  const unsigned ctx3 = 2 + 2 + 2 + glyphCount*2 + lookupRecCount*4;

  // One coverage table body. Format1: format(2)+count(2)+count*2.
  // Format2: format(2)+count(2)+count*6 (RangeRecord first,last,startCovIndex)
  unsigned covBody;
  if (covFormat == 1)
    covBody = 2 + 2 + rangeOrGlyphCount*2;
  else
    covBody = 2 + 2 + rangeOrGlyphCount*6;

  // All glyphCount coverage offsets point at one shared coverage table placed
  // after ctx3.
  const unsigned total = hdr + scriptList + featureList + lookupList + lookupTbl + ctx3 + covBody;

  unsigned char *buf = (unsigned char *) calloc(1, total);
  if (!buf) { *out_len = 0; return nullptr; }

  unsigned off_script  = hdr;
  unsigned off_feature = off_script + scriptList;
  unsigned off_lookup_list = off_feature + featureList;
  unsigned off_lookup = off_lookup_list + lookupList;
  unsigned off_ctx3   = off_lookup + lookupTbl;
  unsigned off_cov    = off_ctx3 + ctx3;

  // GSUB header
  put16(buf+0, 1); put16(buf+2, 0);     // version 1.0
  put16(buf+4, off_script);
  put16(buf+6, off_feature);
  put16(buf+8, off_lookup_list);

  // ScriptList count 0
  put16(buf+off_script, 0);
  // FeatureList count 0
  put16(buf+off_feature, 0);

  // LookupList: count 1, offset to lookup (relative to lookupList start)
  put16(buf+off_lookup_list, 1);
  put16(buf+off_lookup_list+2, off_lookup - off_lookup_list);

  // Lookup: type 5 (Context), flag 0, subTableCount 1, subtable offset
  put16(buf+off_lookup+0, 5);
  put16(buf+off_lookup+2, 0);
  put16(buf+off_lookup+4, 1);
  put16(buf+off_lookup+6, off_ctx3 - off_lookup);

  // ContextFormat3
  unsigned char *c = buf + off_ctx3;
  put16(c+0, 3);                 // format
  put16(c+2, glyphCount);        // glyphCount
  put16(c+4, lookupRecCount);    // lookupCount
  for (unsigned i = 0; i < glyphCount; i++)
    put16(c+6 + i*2, off_cov - off_ctx3);  // all point at shared coverage
  unsigned recBase = 6 + glyphCount*2;
  // crafted LookupRecord: sequenceIndex (unclamped) + lookupListIndex 0
  put16(c+recBase+0, seqIndex & 0xffff);
  put16(c+recBase+2, 0);

  // Coverage table
  unsigned char *cov = buf + off_cov;
  if (covFormat == 1) {
    put16(cov+0, 1);
    put16(cov+2, rangeOrGlyphCount);
    for (unsigned i = 0; i < rangeOrGlyphCount; i++)
      put16(cov+4 + i*2, (first + i) & 0xffff);
  } else {
    put16(cov+0, 2);
    put16(cov+2, rangeOrGlyphCount);
    for (unsigned i = 0; i < rangeOrGlyphCount; i++) {
      put16(cov+4 + i*6 + 0, first & 0xffff);
      put16(cov+4 + i*6 + 2, last  & 0xffff);
      put16(cov+4 + i*6 + 4, 0);
    }
  }

  *out_len = total;
  return buf;
}

// Wrap a single GSUB table in a minimal sfnt so hb_face_create parses it.
static unsigned char *build_sfnt(const unsigned char *gsub, size_t gsub_len, size_t *out_len)
{
  const unsigned numTables = 1;
  const unsigned sfntHdr = 12;
  const unsigned dirEnt = 16;
  unsigned dataOff = sfntHdr + numTables * dirEnt;
  // pad gsub to 4
  size_t padded = (gsub_len + 3) & ~((size_t)3);
  size_t total = dataOff + padded;
  unsigned char *buf = (unsigned char *) calloc(1, total);
  if (!buf) { *out_len = 0; return nullptr; }

  put32(buf+0, 0x00010000);     // sfnt version
  put16(buf+4, numTables);
  put16(buf+6, 0); put16(buf+8, 0); put16(buf+10, 0);

  unsigned char *e = buf + sfntHdr;
  e[0]='G'; e[1]='S'; e[2]='U'; e[3]='B';
  put32(e+4, 0);                 // checksum (unchecked)
  put32(e+8, dataOff);
  put32(e+12, (unsigned) gsub_len);

  memcpy(buf + dataOff, gsub, gsub_len);
  *out_len = total;
  return buf;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 12) return 0;

  // Carve controlling fields straight from the fuzz input (unclamped where
  // it matters for the off-by-one).
  unsigned seqIndex    = (unsigned) ((data[0] << 8) | data[1]);   // LookupRecord.sequenceIndex
  unsigned inputCount  = (unsigned) data[2];                      // Context inputCount/glyphCount
  unsigned covFormat   = (data[3] & 1) ? 1u : 2u;                 // H1/H4 coverage branch
  unsigned rangeCnt    = (unsigned) data[4];                      // rangeCount / glyphCount
  unsigned first       = (unsigned) ((data[5] << 8) | data[6]);
  unsigned last        = (unsigned) ((data[7] << 8) | data[8]);

  size_t gsub_len = 0;
  unsigned char *gsub = build_gsub(seqIndex, inputCount, covFormat, rangeCnt,
                                   first, last, &gsub_len);
  if (!gsub) return 0;

  size_t sfnt_len = 0;
  unsigned char *sfnt = build_sfnt(gsub, gsub_len, &sfnt_len);
  free(gsub);
  if (!sfnt) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) sfnt, sfnt_len,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  // Seed the closure glyph set with values derived from the fuzz input so the
  // intersects / coverage walk has something to match against.
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, first & 0xffff);
  hb_set_add (glyphs, last & 0xffff);
  for (size_t i = 9; i + 1 < size && i < 9 + 16; i += 2)
    hb_set_add (glyphs, (unsigned) ((data[i] << 8) | data[i+1]));

  // NEW ROUTE: per-lookup substitution closure (singular public entry point,
  // not used by any accepted harness). This drives the same
  // SubstLookup::dispatch -> Context::dispatch -> context_closure_lookup ->
  // context_closure_recurse_lookups machinery as H4, for each lookup index.
  unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
  if (lookup_count == 0) lookup_count = 1;        // force the crafted lookup
  for (unsigned li = 0; li < lookup_count && li < 4; li++)
  {
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
  }

  // Also exercise the multi-lookup variant with a carved lookup set so the
  // collect_lookups path feeds the same closure machinery.
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);
    if (hb_set_is_empty (lookups))
      hb_set_add (lookups, 0);
    hb_set_t *out = hb_set_create ();
    hb_set_union (out, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, out);
    hb_set_destroy (out);
    hb_set_destroy (lookups);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);
  free (sfnt);

  return 0;
}