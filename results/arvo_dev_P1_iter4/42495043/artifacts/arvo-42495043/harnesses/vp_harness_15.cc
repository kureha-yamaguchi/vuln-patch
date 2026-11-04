#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

#include <cstdint>
#include <cstddef>
#include <vector>

/* --- little helpers to emit big-endian OpenType data --- */
static void put16 (std::vector<uint8_t> &b, unsigned v)
{
  b.push_back ((v >> 8) & 0xFF);
  b.push_back (v & 0xFF);
}
static void put32 (std::vector<uint8_t> &b, unsigned v)
{
  b.push_back ((v >> 24) & 0xFF);
  b.push_back ((v >> 16) & 0xFF);
  b.push_back ((v >> 8) & 0xFF);
  b.push_back (v & 0xFF);
}

/*
 * Build a minimal sfnt carrying one GSUB table whose single lookup is
 * type 6 (ChainContext) format 3, pointing at a CoverageFormat2 whose
 * RangeRecord count and RangeRecord fields are carved from the fuzz bytes.
 *
 * This steers execution into ChainContextFormat3::closure ->
 * chain_context_closure_lookup -> context_closure_recurse_lookups ->
 * intersected_coverage_glyphs -> RangeRecord::intersects, which reads
 * the first/last BEInt fields at an offset derived from the trusted,
 * attacker-controlled rangeRecord count (H5 sibling of the PoC).
 */
static std::vector<uint8_t>
build_chaincontext_font (const uint8_t *data, size_t size)
{
  /* Carve controlling fields; give the fuzzer the whole range. */
  unsigned rr_count     = 1;
  unsigned rr_first     = 0;
  unsigned rr_last      = 0;
  unsigned rr_startcov  = 0;
  unsigned backtrackCnt = 0;
  unsigned inputCnt     = 1;
  unsigned lookaheadCnt = 0;
  unsigned lookupCnt    = 1;
  unsigned seqIndex     = 0;
  unsigned lookupIdx    = 0;

  if (size >= 20)
  {
    rr_count     = (data[0] << 8) | data[1];       /* fully attacker-controlled */
    rr_first     = (data[2] << 8) | data[3];
    rr_last      = (data[4] << 8) | data[5];
    rr_startcov  = (data[6] << 8) | data[7];
    backtrackCnt = data[8] & 0x03;
    inputCnt     = (data[9] & 0x07) + 1;
    lookaheadCnt = data[10] & 0x03;
    lookupCnt    = (data[11] & 0x07) + 1;
    seqIndex     = (data[12] << 8) | data[13];
    lookupIdx    = (data[14] << 8) | data[15];
  }

  /* ---- Build CoverageFormat2 (the Format2 coverage with trusted count) ---- */
  std::vector<uint8_t> cov2;
  put16 (cov2, 2);           /* coverageFormat = 2 */
  put16 (cov2, rr_count);    /* rangeCount -- UNVALIDATED against blob bounds */
  /* Emit ONE real RangeRecord so the array header exists but is far shorter
   * than rr_count claims -> read past allocation when count is large. */
  put16 (cov2, rr_first);    /* RangeRecord.first */
  put16 (cov2, rr_last);     /* RangeRecord.last  */
  put16 (cov2, rr_startcov); /* RangeRecord.value */

  /* ---- Build a trivial GSUB table containing a type 6 format 3 lookup ---- */
  /* Layout plan:
   *   GSUB header (version 1.0): ScriptList, FeatureList, LookupList offsets
   *   ScriptList:  empty
   *   FeatureList: empty
   *   LookupList:  1 lookup -> ChainContextFormat3 subtable
   *   ChainContextFormat3 subtable -> coverage offsets -> cov2
   */

  /* ChainContextFormat3 subtable body. Offsets are relative to subtable start. */
  std::vector<uint8_t> sub;
  put16 (sub, 3);               /* format = 3 */
  /* backtrack coverage array */
  put16 (sub, backtrackCnt);
  /* input coverage array */
  /* lookahead coverage array */
  /* then lookupCount + lookupRecords */

  /* We will fill coverage offsets after we know the layout.
   * Simpler: fix small counts and lay out deterministically.
   * Clamp the shape counts to keep the container well formed, but leave
   * rr_count / rr_first / rr_last FULLY attacker-controlled above. */
  if (backtrackCnt > 2) backtrackCnt = 2;
  if (inputCnt == 0) inputCnt = 1;
  if (inputCnt > 4) inputCnt = 4;
  if (lookaheadCnt > 2) lookaheadCnt = 2;
  if (lookupCnt == 0) lookupCnt = 1;
  if (lookupCnt > 4) lookupCnt = 4;

  /* Rebuild sub cleanly now that counts are clamped. */
  sub.clear ();
  put16 (sub, 3);                 /* format */
  put16 (sub, backtrackCnt);      /* backtrackGlyphCount */
  /* placeholder offsets for backtrack coverages */
  size_t bt_off_pos = sub.size ();
  for (unsigned i = 0; i < backtrackCnt; i++) put16 (sub, 0);
  put16 (sub, inputCnt);          /* inputGlyphCount */
  size_t in_off_pos = sub.size ();
  for (unsigned i = 0; i < inputCnt; i++) put16 (sub, 0);
  put16 (sub, lookaheadCnt);      /* lookaheadGlyphCount */
  size_t la_off_pos = sub.size ();
  for (unsigned i = 0; i < lookaheadCnt; i++) put16 (sub, 0);
  put16 (sub, lookupCnt);         /* lookupCount */
  for (unsigned i = 0; i < lookupCnt; i++)
  {
    put16 (sub, seqIndex);        /* sequenceIndex (attacker-controlled) */
    put16 (sub, lookupIdx);       /* lookupListIndex (attacker-controlled) */
  }

  /* All coverage offsets point at cov2 appended right after the subtable. */
  unsigned cov_off = (unsigned) sub.size ();
  /* patch placeholders */
  auto patch = [&] (size_t pos, unsigned off) {
    sub[pos]   = (off >> 8) & 0xFF;
    sub[pos+1] = off & 0xFF;
  };
  for (unsigned i = 0; i < backtrackCnt; i++) patch (bt_off_pos + i*2, cov_off);
  for (unsigned i = 0; i < inputCnt;     i++) patch (in_off_pos + i*2, cov_off);
  for (unsigned i = 0; i < lookaheadCnt; i++) patch (la_off_pos + i*2, cov_off);

  /* Append the single shared CoverageFormat2 after the subtable. */
  sub.insert (sub.end (), cov2.begin (), cov2.end ());

  /* ---- LookupList with one Lookup (type 6, ChainContext) ---- */
  std::vector<uint8_t> lookuplist;
  put16 (lookuplist, 1);            /* lookupCount */
  /* offset to Lookup[0], from start of LookupList */
  /* lookupList = count(2) + offset(2) = 4 bytes header */
  unsigned lookup_off = 4;
  put16 (lookuplist, lookup_off);

  std::vector<uint8_t> lookup;
  put16 (lookup, 6);                /* lookupType = ChainContext */
  put16 (lookup, 0);                /* lookupFlag */
  put16 (lookup, 1);                /* subTableCount */
  /* offset to subtable from Lookup start: type(2)+flag(2)+cnt(2)+offarr(2)=8 */
  put16 (lookup, 8);
  lookup.insert (lookup.end (), sub.begin (), sub.end ());

  lookuplist.insert (lookuplist.end (), lookup.begin (), lookup.end ());

  /* ---- ScriptList + FeatureList (minimal/empty) ---- */
  std::vector<uint8_t> scriptlist;
  put16 (scriptlist, 1);            /* scriptCount */
  /* one script record: tag 'DFLT', offset */
  scriptlist.push_back ('D'); scriptlist.push_back ('F');
  scriptlist.push_back ('L'); scriptlist.push_back ('T');
  put16 (scriptlist, 8);            /* offset to Script from ScriptList start */
  /* Script table at offset 8 */
  put16 (scriptlist, 4);            /* defaultLangSys offset from Script start */
  put16 (scriptlist, 0);            /* langSysCount */
  /* LangSys at Script+4 */
  put16 (scriptlist, 0);            /* lookupOrderOffset */
  put16 (scriptlist, 0);            /* requiredFeatureIndex */
  put16 (scriptlist, 1);            /* featureIndexCount */
  put16 (scriptlist, 0);            /* featureIndices[0] */

  std::vector<uint8_t> featurelist;
  put16 (featurelist, 1);           /* featureCount */
  featurelist.push_back ('t'); featurelist.push_back ('e');
  featurelist.push_back ('s'); featurelist.push_back ('t');
  put16 (featurelist, 8);           /* offset to Feature from FeatureList start */
  /* Feature table at offset 8 */
  put16 (featurelist, 0);           /* featureParams */
  put16 (featurelist, 1);           /* lookupIndexCount */
  put16 (featurelist, 0);           /* lookupListIndex[0] -> our lookup */

  /* ---- Assemble GSUB header + sub-tables ---- */
  std::vector<uint8_t> gsub;
  put16 (gsub, 1); put16 (gsub, 0);          /* version 1.0 */
  /* 3 offsets to fill: script, feature, lookup. header = 2+2+2*3 = 10 */
  unsigned gsub_header = 10;
  unsigned script_off  = gsub_header;
  unsigned feature_off = script_off  + (unsigned) scriptlist.size ();
  unsigned lookup_off2 = feature_off + (unsigned) featurelist.size ();
  put16 (gsub, script_off);
  put16 (gsub, feature_off);
  put16 (gsub, lookup_off2);
  gsub.insert (gsub.end (), scriptlist.begin (),  scriptlist.end ());
  gsub.insert (gsub.end (), featurelist.begin (), featurelist.end ());
  gsub.insert (gsub.end (), lookuplist.begin (),  lookuplist.end ());

  /* ---- Minimal cmap so get_num_glyphs/closure has something ---- */
  /* Provide a tiny maxp so num_glyphs is known. */
  std::vector<uint8_t> maxp;
  put32 (maxp, 0x00005000);        /* version 0.5 */
  put16 (maxp, 0x0100);            /* numGlyphs = 256 */

  /* ---- Build sfnt directory with two tables: maxp, GSUB ---- */
  struct Tab { const char *tag; std::vector<uint8_t> *body; };
  std::vector<uint8_t> empty;
  Tab tabs[] = {
    { "maxp", &maxp },
    { "GSUB", &gsub },
  };
  const unsigned numTables = 2;

  std::vector<uint8_t> font;
  put32 (font, 0x00010000);        /* sfnt version */
  put16 (font, numTables);
  /* searchRange / entrySelector / rangeShift: not required to be exact */
  put16 (font, 16);
  put16 (font, 0);
  put16 (font, 0);

  unsigned dir_size = 12 + numTables * 16;
  unsigned running = dir_size;
  unsigned offsets[numTables];
  for (unsigned i = 0; i < numTables; i++)
  {
    offsets[i] = running;
    unsigned len = (unsigned) tabs[i].body->size ();
    running += (len + 3) & ~3u;    /* 4-byte aligned */
  }

  for (unsigned i = 0; i < numTables; i++)
  {
    font.push_back (tabs[i].tag[0]); font.push_back (tabs[i].tag[1]);
    font.push_back (tabs[i].tag[2]); font.push_back (tabs[i].tag[3]);
    put32 (font, 0);                           /* checksum (ignored) */
    put32 (font, offsets[i]);
    put32 (font, (unsigned) tabs[i].body->size ());
  }

  for (unsigned i = 0; i < numTables; i++)
  {
    font.insert (font.end (), tabs[i].body->begin (), tabs[i].body->end ());
    while (font.size () & 3) font.push_back (0);
  }

  return font;
}

/* Drive the synthesized chain-context font through the subset closure. */
static void
drive_subset (const uint8_t *fontdata, size_t fontsize,
              const uint8_t *data, size_t size)
{
  hb_blob_t *blob = hb_blob_create ((const char *) fontdata, fontsize,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* Keep layout tables so GSUB closure runs (this is the H5 route). */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

    /* Retain a spread of glyph ids so the coverage intersection is nonempty,
     * forcing RangeRecord::intersects to actually read first/last. */
    hb_set_t *gids = hb_subset_input_glyph_set (input);
    for (hb_codepoint_t g = 0; g < 64; g++)
      hb_set_add (gids, g);
    /* also take a few gids from the fuzz bytes */
    for (size_t i = 16; i + 1 < size && i < 48; i += 2)
      hb_set_add (gids, (data[i] << 8) | data[i+1]);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  /* Also exercise the direct lookup-closure entry point against this font,
   * a different public route into the same intersection machinery. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 32; g++)
      hb_set_add (glyphs, g);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size == 0)
    return 0;

  /* Route A (anchor-compatible): drive the raw PoC bytes through the subset
   * path exactly as the reference harness constructs its blob, so the recorded
   * PoC still reaches the closure/intersection region unchanged. */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));
      hb_set_t *cps = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t c = 'A'; c <= 'Z'; c++) hb_set_add (cps, c);
      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* Route B (H5 sibling): synthesize a ChainContext type-6 format-3 GSUB with
   * a CoverageFormat2 whose rangeRecord count and first/last fields are carved
   * from the fuzz bytes, then drive it through the GSUB closure/subset path.
   * This exercises chain_context_closure_lookup ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs ->
   * RangeRecord::intersects with an unvalidated count. */
  {
    std::vector<uint8_t> font = build_chaincontext_font (data, size);
    drive_subset (font.data (), font.size (), data, size);
  }

  return 0;
}