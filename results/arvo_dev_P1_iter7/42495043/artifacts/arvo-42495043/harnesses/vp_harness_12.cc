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

/* H1: CoverageFormat1 path of OT::intersected_coverage_glyphs, reached via a
 * GSUB ContextFormat3 whose referenced Coverage is CoverageFormat1 with an
 * oversized glyphCount and a short backing array.  We drive it through the
 * public single-lookup closure entry point hb_ot_layout_lookup_substitute_closure,
 * a route no accepted harness takes, then also exercise the whole-face closure.
 *
 * The container (sfnt + GSUB skeleton) is emitted here with fixed magic/version
 * bytes so the library takes the ContextFormat3 branch; the fuzzer owns the
 * CoverageFormat1 glyphCount, the ContextFormat3 glyph ids, and the LookupRecord
 * fields through the spliced-in fuzz bytes.
 */

static void w16 (std::vector<uint8_t> &b, unsigned off, uint16_t v)
{
  b[off]     = (uint8_t) (v >> 8);
  b[off + 1] = (uint8_t) (v & 0xff);
}

static void p16 (std::vector<uint8_t> &b, uint16_t v)
{
  b.push_back ((uint8_t) (v >> 8));
  b.push_back ((uint8_t) (v & 0xff));
}

static void p32 (std::vector<uint8_t> &b, uint32_t v)
{
  b.push_back ((uint8_t) (v >> 24));
  b.push_back ((uint8_t) (v >> 16));
  b.push_back ((uint8_t) (v >> 8));
  b.push_back ((uint8_t) (v & 0xff));
}

/* Build a minimal sfnt holding a single table 'GSUB' containing the given bytes. */
static std::vector<uint8_t>
make_sfnt_with_gsub (const std::vector<uint8_t> &gsub)
{
  std::vector<uint8_t> f;
  const uint16_t numTables = 1;

  /* Offset table */
  p32 (f, 0x00010000);      /* sfnt version */
  p16 (f, numTables);       /* numTables */
  p16 (f, 16);              /* searchRange */
  p16 (f, 0);               /* entrySelector */
  p16 (f, 0);               /* rangeShift */

  /* Table record (12 bytes) */
  unsigned tableDataStart = 12 + 16 * numTables;
  f.push_back ('G'); f.push_back ('S'); f.push_back ('U'); f.push_back ('B');
  p32 (f, 0);                               /* checkSum (ignored) */
  p32 (f, tableDataStart);                  /* offset */
  p32 (f, (uint32_t) gsub.size ());         /* length */

  /* Table data, aligned where it already is */
  f.insert (f.end (), gsub.begin (), gsub.end ());
  while (f.size () & 3) f.push_back (0);
  return f;
}

/* Build a GSUB table with:
 *   ScriptList (1 script, DFLT, default langsys referencing feature 0)
 *   FeatureList (1 feature, referencing lookup 0)
 *   LookupList (1 lookup, type 5 = Contextual, 1 subtable, ContextFormat3)
 *     ContextFormat3: glyphCount coverages, each CoverageFormat1 with a
 *     fuzzer-controlled glyphCount and short glyph array (overflow bait),
 *     followed by LookupRecords.
 */
static std::vector<uint8_t>
make_gsub (uint16_t covGlyphCount, uint16_t covNumPresent,
           const uint16_t *covGlyphs, unsigned covGlyphsN,
           uint16_t ctxGlyphCount, uint16_t ctxLookupRecords,
           uint16_t lrSeqIndex, uint16_t lrLookupIndex)
{
  std::vector<uint8_t> g;

  /* GSUB header (version 1.0) */
  p16 (g, 1);        /* major */
  p16 (g, 0);        /* minor */
  unsigned off_scriptList_ptr  = g.size (); p16 (g, 0);
  unsigned off_featureList_ptr = g.size (); p16 (g, 0);
  unsigned off_lookupList_ptr  = g.size (); p16 (g, 0);

  /* ---- ScriptList ---- */
  unsigned scriptListOff = g.size ();
  w16 (g, off_scriptList_ptr, (uint16_t) scriptListOff);
  p16 (g, 1);                         /* scriptCount */
  g.push_back ('D'); g.push_back ('F'); g.push_back ('L'); g.push_back ('T');
  unsigned scriptRecOff_ptr = g.size (); p16 (g, 0);  /* script offset (from scriptList) */

  unsigned scriptTableOff = g.size ();
  w16 (g, scriptRecOff_ptr, (uint16_t) (scriptTableOff - scriptListOff));
  unsigned defLangSys_ptr = g.size (); p16 (g, 0);    /* defaultLangSys offset */
  p16 (g, 0);                                         /* langSysCount */

  unsigned langSysOff = g.size ();
  w16 (g, defLangSys_ptr, (uint16_t) (langSysOff - scriptTableOff));
  p16 (g, 0);        /* lookupOrder */
  p16 (g, 0);        /* requiredFeatureIndex (none would be 0xFFFF; use feature 0) */
  p16 (g, 1);        /* featureIndexCount */
  p16 (g, 0);        /* featureIndex[0] */

  /* ---- FeatureList ---- */
  unsigned featureListOff = g.size ();
  w16 (g, off_featureList_ptr, (uint16_t) featureListOff);
  p16 (g, 1);                         /* featureCount */
  g.push_back ('t'); g.push_back ('e'); g.push_back ('s'); g.push_back ('t');
  unsigned featureRec_ptr = g.size (); p16 (g, 0);

  unsigned featureTableOff = g.size ();
  w16 (g, featureRec_ptr, (uint16_t) (featureTableOff - featureListOff));
  p16 (g, 0);        /* featureParams */
  p16 (g, 1);        /* lookupIndexCount */
  p16 (g, 0);        /* lookupListIndex[0] */

  /* ---- LookupList ---- */
  unsigned lookupListOff = g.size ();
  w16 (g, off_lookupList_ptr, (uint16_t) lookupListOff);
  p16 (g, 1);                         /* lookupCount */
  unsigned lookup_ptr = g.size (); p16 (g, 0);

  unsigned lookupOff = g.size ();
  w16 (g, lookup_ptr, (uint16_t) (lookupOff - lookupListOff));
  p16 (g, 5);        /* lookupType = Contextual */
  p16 (g, 0);        /* lookupFlag */
  p16 (g, 1);        /* subTableCount */
  unsigned subtable_ptr = g.size (); p16 (g, 0);

  /* ---- ContextFormat3 subtable ---- */
  unsigned subtableOff = g.size ();
  w16 (g, subtable_ptr, (uint16_t) (subtableOff - lookupOff));
  p16 (g, 3);                 /* format = 3 */
  p16 (g, ctxGlyphCount);     /* glyphCount (coverage count) */
  p16 (g, ctxLookupRecords);  /* lookupRecordCount */

  /* coverageOffsets[glyphCount] -- each points to a CoverageFormat1 table.
   * We make one real CoverageFormat1 and point every slot at it. */
  std::vector<unsigned> cov_ptr;
  for (unsigned i = 0; i < ctxGlyphCount; i++)
  {
    cov_ptr.push_back (g.size ());
    p16 (g, 0);
  }

  /* LookupRecords: sequenceIndex, lookupListIndex */
  for (unsigned i = 0; i < ctxLookupRecords; i++)
  {
    p16 (g, lrSeqIndex);
    p16 (g, lrLookupIndex);
  }

  /* The CoverageFormat1 table (shared by all slots). */
  unsigned covOff = g.size ();
  for (unsigned i = 0; i < ctxGlyphCount; i++)
    w16 (g, cov_ptr[i], (uint16_t) (covOff - subtableOff));

  p16 (g, 1);              /* coverageFormat = 1 */
  p16 (g, covGlyphCount);  /* glyphCount -- FUZZER CONTROLLED, can be oversized */
  /* Only write covNumPresent real entries; glyphCount may exceed this to
   * trigger the out-of-bounds read in intersected_coverage_glyphs. */
  for (unsigned i = 0; i < covNumPresent; i++)
    p16 (g, (i < covGlyphsN) ? covGlyphs[i] : (uint16_t) (i + 1));

  return g;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Carve the controlling fields from the first bytes. Give the fuzzer the full
   * range of the dangerous Coverage glyphCount (do not clamp to backing size). */
  if (size < 16) return 0;

  uint16_t covGlyphCount  = (uint16_t) ((data[0] << 8) | data[1]);   /* CoverageFormat1 glyphCount (unclamped) */
  uint16_t covNumPresent  = (uint16_t) (data[2] % 8);                /* how many real entries we actually write */
  uint16_t ctxGlyphCount  = (uint16_t) (1 + (data[3] % 3));          /* ContextFormat3 coverage slots */
  uint16_t ctxLR          = (uint16_t) (1 + (data[4] % 3));          /* lookup record count */
  uint16_t lrSeqIndex     = (uint16_t) (data[5] % 4);                /* LookupRecord.sequenceIndex */
  uint16_t lrLookupIndex  = (uint16_t) (data[6] % 2);               /* LookupRecord.lookupListIndex */

  /* A few fuzzer-chosen glyph ids to populate the (short) real coverage array. */
  uint16_t covGlyphs[8];
  for (unsigned i = 0; i < 8; i++)
    covGlyphs[i] = (uint16_t) ((data[7 + (i % (size - 7))] << 8) | data[8 + (i % (size - 8))]);

  std::vector<uint8_t> gsub = make_gsub (covGlyphCount, covNumPresent,
                                         covGlyphs, 8,
                                         ctxGlyphCount, ctxLR,
                                         lrSeqIndex, lrLookupIndex);
  std::vector<uint8_t> sfnt = make_sfnt_with_gsub (gsub);

  hb_blob_t *blob = hb_blob_create ((const char *) sfnt.data (), sfnt.size (),
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Seed the glyph set that closure walks over, from fuzzed glyph ids so the
   * CoverageFormat1 intersection actually probes glyphs the set reports present. */
  hb_set_t *glyphs = hb_set_create ();
  for (unsigned i = 0; i < 8; i++)
    hb_set_add (glyphs, covGlyphs[i]);
  hb_set_add (glyphs, 1);
  hb_set_add (glyphs, 2);

  /* NEW ROUTE: single-lookup public closure entry point. No accepted harness
   * drives this path; it calls OT::SubstLookup::closure directly for lookup 0,
   * which dispatches ContextFormat3 -> context_closure_lookup ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs over our
   * CoverageFormat1 table. */
  unsigned lookup_count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
  for (unsigned li = 0; li < lookup_count && li < 4; li++)
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

  /* Also exercise the whole-face closure over a collected lookup set, which
   * re-enters the same machinery through hb_ot_layout_lookups_substitute_closure. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);
    hb_set_t *out = hb_set_create ();
    hb_set_union (out, glyphs);
    hb_ot_layout_lookups_substitute_closure (face, lookups, out);
    hb_set_destroy (out);
    hb_set_destroy (lookups);
  }

  hb_set_destroy (glyphs);

  /* And finally the subset path (the anchored route), so mutation can keep
   * reaching the Format2 crash family too; this makes the recorded PoC a valid
   * seed while the primary probe above opens the Format1 single-lookup route. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_t *unis = hb_subset_input_unicode_set (input);
      hb_set_add (unis, 'A');
      hb_set_add (unis, 'B');
      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}