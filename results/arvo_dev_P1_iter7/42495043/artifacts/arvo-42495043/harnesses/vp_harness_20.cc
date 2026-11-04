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

/* --- little helpers for big-endian serialization --- */
static void put16 (std::vector<uint8_t> &b, unsigned off, uint16_t v)
{
  if (off + 2 > b.size ()) b.resize (off + 2, 0);
  b[off]     = (v >> 8) & 0xff;
  b[off + 1] = v & 0xff;
}
static void put32 (std::vector<uint8_t> &b, unsigned off, uint32_t v)
{
  if (off + 4 > b.size ()) b.resize (off + 4, 0);
  b[off]     = (v >> 24) & 0xff;
  b[off + 1] = (v >> 16) & 0xff;
  b[off + 2] = (v >> 8) & 0xff;
  b[off + 3] = v & 0xff;
}
static void app16 (std::vector<uint8_t> &b, uint16_t v)
{ b.push_back ((v >> 8) & 0xff); b.push_back (v & 0xff); }

/*
 * Build a GSUB table containing a single lookup of type 6
 * (ChainContext), format 3, whose backtrack / input / lookahead
 * Coverage tables and LookupRecords are carved from the fuzz bytes.
 *
 * ChainContextFormat3 layout:
 *   uint16 format = 3
 *   uint16 backtrackCount
 *   Offset16 backtrackCoverage[backtrackCount]
 *   uint16 inputCount
 *   Offset16 inputCoverage[inputCount]
 *   uint16 lookaheadCount
 *   Offset16 lookaheadCoverage[lookaheadCount]
 *   uint16 lookupCount
 *   LookupRecord lookupRecords[lookupCount]  (seqIndex, lookupListIndex)
 *
 * The Coverage tables we append are deliberately crafted from fuzz
 * bytes (format 1 or 2) and can declare counts far larger than the
 * bytes actually present, so the intersects/intersected_coverage_glyphs
 * loops read off the end -- the ChainContextFormat3 variant of the bug.
 */
static std::vector<uint8_t>
build_gsub (const uint8_t *data, size_t size)
{
  std::vector<uint8_t> gsub;

  /* GSUB header */
  app16 (gsub, 1);  /* major */
  app16 (gsub, 0);  /* minor */
  unsigned scriptList_off_pos  = gsub.size (); app16 (gsub, 0);
  unsigned featureList_off_pos = gsub.size (); app16 (gsub, 0);
  unsigned lookupList_off_pos  = gsub.size (); app16 (gsub, 0);

  /* ScriptList: one script 'DFLT' -> one default langsys -> feature 0 */
  unsigned scriptList_off = gsub.size ();
  put16 (gsub, scriptList_off_pos, scriptList_off);
  app16 (gsub, 1);                 /* scriptCount */
  gsub.push_back ('D'); gsub.push_back ('F');
  gsub.push_back ('L'); gsub.push_back ('T');
  unsigned script_off_pos = gsub.size (); app16 (gsub, 0);
  unsigned script_off = gsub.size ();
  put16 (gsub, script_off_pos, script_off - scriptList_off);
  unsigned defLangSys_off_pos = gsub.size (); app16 (gsub, 0);
  app16 (gsub, 0);                 /* langSysCount */
  unsigned langsys_off = gsub.size ();
  put16 (gsub, defLangSys_off_pos, langsys_off - script_off);
  app16 (gsub, 0);                 /* lookupOrder */
  app16 (gsub, 0xffff);            /* requiredFeatureIndex */
  app16 (gsub, 1);                 /* featureIndexCount */
  app16 (gsub, 0);                 /* featureIndex[0] */

  /* FeatureList: one feature 'test' -> lookup 0 */
  unsigned featureList_off = gsub.size ();
  put16 (gsub, featureList_off_pos, featureList_off);
  app16 (gsub, 1);                 /* featureCount */
  gsub.push_back ('t'); gsub.push_back ('e');
  gsub.push_back ('s'); gsub.push_back ('t');
  unsigned feat_off_pos = gsub.size (); app16 (gsub, 0);
  unsigned feat_off = gsub.size ();
  put16 (gsub, feat_off_pos, feat_off - featureList_off);
  app16 (gsub, 0);                 /* featureParams */
  app16 (gsub, 1);                 /* lookupIndexCount */
  app16 (gsub, 0);                 /* lookupListIndex[0] */

  /* LookupList: one lookup, type 6 (ChainContext) */
  unsigned lookupList_off = gsub.size ();
  put16 (gsub, lookupList_off_pos, lookupList_off);
  app16 (gsub, 1);                 /* lookupCount */
  unsigned lookup_off_pos = gsub.size (); app16 (gsub, 0);
  unsigned lookup_off = gsub.size ();
  put16 (gsub, lookup_off_pos, lookup_off - lookupList_off);
  app16 (gsub, 6);                 /* lookupType = ChainContext */
  app16 (gsub, 0);                 /* lookupFlag */
  app16 (gsub, 1);                 /* subTableCount */
  unsigned subtable_off_pos = gsub.size (); app16 (gsub, 0);

  /* ---- ChainContextFormat3 subtable ---- */
  unsigned sub_off = gsub.size ();
  put16 (gsub, subtable_off_pos, sub_off - lookup_off);

  /* carve counts from fuzz bytes (kept small so offset arrays stay sane,
     but the Coverage tables themselves declare fuzz-controlled lengths) */
  unsigned cur = 0;
  auto nextb = [&] () -> uint8_t { return cur < size ? data[cur++] : 0; };

  unsigned backtrackCount = nextb () & 0x3;   /* 0..3 */
  unsigned inputCount     = (nextb () & 0x3) + 1; /* 1..4, need >=1 */
  unsigned lookaheadCount = nextb () & 0x3;   /* 0..3 */

  /* placeholders for coverage offsets we fill in after appending them */
  app16 (gsub, backtrackCount);
  std::vector<unsigned> bt_pos;
  for (unsigned i = 0; i < backtrackCount; i++) { bt_pos.push_back (gsub.size ()); app16 (gsub, 0); }

  app16 (gsub, inputCount);
  std::vector<unsigned> in_pos;
  for (unsigned i = 0; i < inputCount; i++) { in_pos.push_back (gsub.size ()); app16 (gsub, 0); }

  app16 (gsub, lookaheadCount);
  std::vector<unsigned> la_pos;
  for (unsigned i = 0; i < lookaheadCount; i++) { la_pos.push_back (gsub.size ()); app16 (gsub, 0); }

  /* LookupRecords: fuzz-controlled seqIndex / lookupListIndex */
  unsigned lookupRecCount = (nextb () & 0x3) + 1; /* 1..4 */
  app16 (gsub, lookupRecCount);
  for (unsigned i = 0; i < lookupRecCount; i++)
  {
    uint16_t seqIndex = (uint16_t) ((nextb () << 8) | nextb ());
    /* lookupListIndex 0 -> recurse back into this same lookup */
    uint16_t lli = 0;
    app16 (gsub, seqIndex);
    app16 (gsub, lli);
  }

  /* Emit one Coverage table that every coverage offset will point at.
     We make it truncated/oversized from fuzz bytes so the array walk
     overruns.  Build a few variants, chosen by fuzz bits, so both the
     CoverageFormat1 glyphArray path and the CoverageFormat2 RangeRecord
     path are exercised in the chain variant. */
  auto emit_coverage = [&] () -> unsigned {
    unsigned off = gsub.size ();
    uint8_t selector = nextb ();
    uint16_t covFormat = (selector & 1) ? 2 : 1;
    app16 (gsub, covFormat);

    /* Declared count comes straight from fuzz bytes -- may exceed what
       we actually append, forcing an over-read. */
    uint16_t declCount = (uint16_t) ((nextb () << 8) | nextb ());
    app16 (gsub, declCount);

    /* Append only a handful of actual entries (far fewer than declCount
       in general), filled with fuzz bytes. */
    unsigned realEntries = (selector >> 1) & 0x7; /* 0..7 */
    if (covFormat == 1)
    {
      for (unsigned i = 0; i < realEntries; i++)
        app16 (gsub, (uint16_t) ((nextb () << 8) | nextb ()));
    }
    else
    {
      for (unsigned i = 0; i < realEntries; i++)
      {
        app16 (gsub, (uint16_t) ((nextb () << 8) | nextb ())); /* first */
        app16 (gsub, (uint16_t) ((nextb () << 8) | nextb ())); /* last  */
        app16 (gsub, (uint16_t) ((nextb () << 8) | nextb ())); /* value */
      }
    }
    return off;
  };

  for (unsigned i = 0; i < backtrackCount; i++)
  { unsigned o = emit_coverage (); put16 (gsub, bt_pos[i], o - sub_off); }
  for (unsigned i = 0; i < inputCount; i++)
  { unsigned o = emit_coverage (); put16 (gsub, in_pos[i], o - sub_off); }
  for (unsigned i = 0; i < lookaheadCount; i++)
  { unsigned o = emit_coverage (); put16 (gsub, la_pos[i], o - sub_off); }

  return gsub;
}

/* Assemble a minimal sfnt wrapping the crafted GSUB plus a couple of
   stub tables so the face is parseable. */
static std::vector<uint8_t>
build_font (const uint8_t *data, size_t size)
{
  std::vector<uint8_t> gsub = build_gsub (data, size);

  /* tiny stub tables (content largely irrelevant to our path) */
  std::vector<uint8_t> maxp;
  app16 (maxp, 0); app16 (maxp, 1); /* version 0x00005000-ish; keep simple */
  maxp.clear ();
  /* maxp 0.5 version: 0x00005000, numGlyphs */
  maxp.push_back (0x00); maxp.push_back (0x00);
  maxp.push_back (0x50); maxp.push_back (0x00);
  app16 (maxp, 16); /* numGlyphs */

  struct Tbl { uint32_t tag; std::vector<uint8_t> *buf; };
  std::vector<uint8_t> empty;
  std::vector<Tbl> tables = {
    { HB_TAG ('G','S','U','B'), &gsub },
    { HB_TAG ('m','a','x','p'), &maxp },
  };

  unsigned numTables = tables.size ();
  std::vector<uint8_t> font;

  /* sfnt header */
  put32 (font, font.size (), 0x00010000);           /* sfnt version */
  app16 (font, numTables);
  /* searchRange / entrySelector / rangeShift */
  unsigned pow2 = 1, log2 = 0;
  while (pow2 * 2 <= numTables) { pow2 *= 2; log2++; }
  app16 (font, pow2 * 16);
  app16 (font, log2);
  app16 (font, numTables * 16 - pow2 * 16);

  unsigned dirSize = 12 + numTables * 16;
  unsigned offset = dirSize;
  /* reserve directory space */
  while (font.size () < dirSize) font.push_back (0);

  for (unsigned i = 0; i < numTables; i++)
  {
    unsigned rec = 12 + i * 16;
    put32 (font, rec, tables[i].tag);
    put32 (font, rec + 4, 0);             /* checksum */
    put32 (font, rec + 8, offset);        /* offset */
    put32 (font, rec + 12, tables[i].buf->size ()); /* length */

    font.insert (font.end (), tables[i].buf->begin (), tables[i].buf->end ());
    while (font.size () & 3) font.push_back (0); /* pad to 4 */
    offset = font.size ();
  }

  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 8) return 0;

  std::vector<uint8_t> font = build_font (data, size);

  hb_blob_t *blob = hb_blob_create ((const char *) font.data (), font.size (),
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Route 1: subset closure over the ChainContextFormat3 GSUB.
     This drives hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain
     -> _gsub_closure_glyphs_lookups_features -> closure machinery, which for
     a chain-context lookup walks chain_context_closure_lookup ->
     context_closure_recurse_lookups -> intersected_coverage_glyphs. ---- */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      /* keep layout tables so GSUB closure actually runs */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      /* request a spread of glyphs/unicodes so coverage intersects fire */
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++) hb_set_add (codepoints, cp);
      for (hb_codepoint_t cp = '0'; cp <= '9'; cp++) hb_set_add (codepoints, cp);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  /* ---- Route 2: direct layout closure entry points over the same crafted
     face. hb_ot_layout_collect_features + hb_ot_layout_collect_lookups feed
     lookup indices into hb_ot_layout_lookup_substitute_closure and
     hb_ot_layout_lookups_substitute_closure, a second (shaping-adjacent)
     path into the chain-context closure machinery. ---- */
  {
    hb_set_t *features = hb_set_create ();
    hb_ot_layout_collect_features (face, HB_OT_TAG_GSUB,
				   nullptr, nullptr, nullptr, features);
    hb_set_destroy (features);

    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 16; g++) hb_set_add (glyphs, g);

    /* drive each collected lookup individually (single-lookup entry) */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    /* and the batched variant over the whole set */
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}