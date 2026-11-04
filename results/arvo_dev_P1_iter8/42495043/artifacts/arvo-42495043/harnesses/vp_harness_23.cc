#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

#include <cstdint>
#include <cstddef>
#include <vector>

/* Helpers for big-endian writes into a byte buffer. */
static void w16 (std::vector<uint8_t> &b, size_t off, unsigned v)
{
  b[off]     = (uint8_t) ((v >> 8) & 0xff);
  b[off + 1] = (uint8_t) (v & 0xff);
}
static void p16 (std::vector<uint8_t> &b, unsigned v)
{
  b.push_back ((uint8_t) ((v >> 8) & 0xff));
  b.push_back ((uint8_t) (v & 0xff));
}
static void p32 (std::vector<uint8_t> &b, uint32_t v)
{
  b.push_back ((uint8_t) ((v >> 24) & 0xff));
  b.push_back ((uint8_t) ((v >> 16) & 0xff));
  b.push_back ((uint8_t) ((v >> 8) & 0xff));
  b.push_back ((uint8_t) (v & 0xff));
}

/*
 * H2: drive hb_subset()'s GSUB closure over a ChainContextSubst (LookupType 6)
 * Format 3 subtable, built in-harness.  The fuzzer controls counts,
 * sequenceIndex, lookupListIndex and the Coverage tables (deliberately
 * truncatable) so that chain_context_closure_lookup ->
 * context_closure_recurse_lookups -> intersected_coverage_glyphs reads
 * RangeRecord fields possibly out of bounds.
 */
static std::vector<uint8_t>
build_chaincontext_gsub (const uint8_t *data, size_t size)
{
  /* Carve controlling fields from the fuzz bytes. */
  unsigned backtrackCount = size > 0 ? data[0] & 0x3 : 1;
  unsigned inputCount     = size > 1 ? data[1] & 0x3 : 2;
  unsigned lookaheadCount = size > 2 ? data[2] & 0x3 : 1;
  unsigned lookupCount    = size > 3 ? data[3] & 0x3 : 1;
  unsigned seqIndex       = size > 4 ? data[4] : 0;
  unsigned lookupListIdx  = size > 5 ? data[5] : 0;
  unsigned covFormat      = size > 6 ? (1 + (data[6] & 1)) : 2; /* 1 or 2 */
  unsigned rangeCount     = size > 7 ? data[7] : 1;             /* inflated */
  unsigned covFirst       = size > 9 ? ((data[8] << 8) | data[9]) : 1;
  unsigned covLast        = size > 11 ? ((data[10] << 8) | data[11]) : 5;

  /* ---- Build the ChainContextSubst Format3 subtable ---- */
  std::vector<uint8_t> sub;
  /* We will emit:
   *   uint16 format = 3
   *   uint16 backtrackCount
   *   Offset16 backtrackCoverage[backtrackCount]
   *   uint16 inputCount
   *   Offset16 inputCoverage[inputCount]
   *   uint16 lookaheadCount
   *   Offset16 lookaheadCoverage[lookaheadCount]
   *   uint16 lookupCount
   *   LookupRecord[lookupCount]  (seqIndex, lookupListIndex)
   * ...then one shared (truncatable) Coverage table all offsets point into.
   */
  p16 (sub, 3); /* format */

  p16 (sub, backtrackCount);
  size_t backtrackOffPos = sub.size ();
  for (unsigned i = 0; i < backtrackCount; i++) p16 (sub, 0);

  p16 (sub, inputCount);
  size_t inputOffPos = sub.size ();
  for (unsigned i = 0; i < inputCount; i++) p16 (sub, 0);

  p16 (sub, lookaheadCount);
  size_t lookaheadOffPos = sub.size ();
  for (unsigned i = 0; i < lookaheadCount; i++) p16 (sub, 0);

  p16 (sub, lookupCount);
  for (unsigned i = 0; i < lookupCount; i++)
  {
    p16 (sub, seqIndex);
    p16 (sub, lookupListIdx);
  }

  /* Shared Coverage table, placed at current end of subtable. */
  unsigned covOff = (unsigned) sub.size ();
  if (covFormat == 1)
  {
    p16 (sub, 1);          /* coverage format 1 */
    p16 (sub, rangeCount); /* glyphCount (inflated vs actual) */
    /* Emit only a couple of glyph ids regardless of the declared count so the
     * table can be truncated relative to glyphCount. */
    p16 (sub, covFirst & 0xffff);
    p16 (sub, covLast & 0xffff);
  }
  else
  {
    p16 (sub, 2);          /* coverage format 2 */
    p16 (sub, rangeCount); /* rangeCount (inflated vs actual) */
    /* Emit only ONE RangeRecord even though rangeCount may be large. */
    p16 (sub, covFirst & 0xffff); /* startGlyphID */
    p16 (sub, covLast & 0xffff);  /* endGlyphID   */
    p16 (sub, 0);                 /* startCoverageIndex */
  }

  /* Point every coverage offset at the shared coverage table. */
  for (unsigned i = 0; i < backtrackCount; i++) w16 (sub, backtrackOffPos + 2 * i, covOff);
  for (unsigned i = 0; i < inputCount; i++)     w16 (sub, inputOffPos + 2 * i, covOff);
  for (unsigned i = 0; i < lookaheadCount; i++) w16 (sub, lookaheadOffPos + 2 * i, covOff);

  /* ---- Lookup (type 6, ChainContextSubst) ---- */
  std::vector<uint8_t> lookup;
  p16 (lookup, 6); /* lookupType = ChainContextSubst */
  p16 (lookup, 0); /* lookupFlag */
  p16 (lookup, 1); /* subTableCount */
  size_t subOffPos = lookup.size ();
  p16 (lookup, 0); /* subtable offset placeholder */
  unsigned subOff = (unsigned) lookup.size ();
  w16 (lookup, subOffPos, subOff);
  lookup.insert (lookup.end (), sub.begin (), sub.end ());

  /* ---- LookupList ---- */
  std::vector<uint8_t> lookupList;
  p16 (lookupList, 1); /* lookupCount */
  size_t lookupOffPos = lookupList.size ();
  p16 (lookupList, 0); /* lookup offset placeholder */
  unsigned lookupOff = (unsigned) lookupList.size ();
  w16 (lookupList, lookupOffPos, lookupOff);
  lookupList.insert (lookupList.end (), lookup.begin (), lookup.end ());

  /* ---- FeatureList (one feature referencing lookup 0) ---- */
  std::vector<uint8_t> featureTable;
  p16 (featureTable, 0); /* featureParams */
  p16 (featureTable, 1); /* lookupIndexCount */
  p16 (featureTable, 0); /* lookupListIndex 0 */

  std::vector<uint8_t> featureList;
  p16 (featureList, 1);                 /* featureCount */
  featureList.push_back ('t'); featureList.push_back ('e');
  featureList.push_back ('s'); featureList.push_back ('t'); /* tag */
  size_t featOffPos = featureList.size ();
  p16 (featureList, 0);                 /* feature offset placeholder */
  unsigned featOff = (unsigned) featureList.size ();
  w16 (featureList, featOffPos, featOff);
  featureList.insert (featureList.end (), featureTable.begin (), featureTable.end ());

  /* ---- ScriptList (DFLT -> dflt langsys referencing feature 0) ---- */
  std::vector<uint8_t> langSys;
  p16 (langSys, 0);      /* lookupOrder */
  p16 (langSys, 0xffff); /* requiredFeatureIndex = none */
  p16 (langSys, 1);      /* featureIndexCount */
  p16 (langSys, 0);      /* featureIndex 0 */

  std::vector<uint8_t> scriptTable;
  size_t dfltOffPos = scriptTable.size ();
  p16 (scriptTable, 0); /* defaultLangSys offset placeholder */
  p16 (scriptTable, 0); /* langSysCount */
  unsigned dfltOff = (unsigned) scriptTable.size ();
  w16 (scriptTable, dfltOffPos, dfltOff);
  scriptTable.insert (scriptTable.end (), langSys.begin (), langSys.end ());

  std::vector<uint8_t> scriptList;
  p16 (scriptList, 1);                 /* scriptCount */
  scriptList.push_back ('D'); scriptList.push_back ('F');
  scriptList.push_back ('L'); scriptList.push_back ('T'); /* tag */
  size_t scriptOffPos = scriptList.size ();
  p16 (scriptList, 0);                 /* script offset placeholder */
  unsigned scriptOff = (unsigned) scriptList.size ();
  w16 (scriptList, scriptOffPos, scriptOff);
  scriptList.insert (scriptList.end (), scriptTable.begin (), scriptTable.end ());

  /* ---- GSUB header ---- */
  std::vector<uint8_t> gsub;
  p32 (gsub, 0x00010000);            /* version 1.0 */
  size_t scriptListOffPos = gsub.size (); p16 (gsub, 0);
  size_t featureListOffPos = gsub.size (); p16 (gsub, 0);
  size_t lookupListOffPos = gsub.size (); p16 (gsub, 0);

  unsigned scriptListOff = (unsigned) gsub.size ();
  w16 (gsub, scriptListOffPos, scriptListOff);
  gsub.insert (gsub.end (), scriptList.begin (), scriptList.end ());

  unsigned featureListOff = (unsigned) gsub.size ();
  w16 (gsub, featureListOffPos, featureListOff);
  gsub.insert (gsub.end (), featureList.begin (), featureList.end ());

  unsigned lookupListOff = (unsigned) gsub.size ();
  w16 (gsub, lookupListOffPos, lookupListOff);
  gsub.insert (gsub.end (), lookupList.begin (), lookupList.end ());

  return gsub;
}

/* Wrap a single-table GSUB into a minimal sfnt. */
static std::vector<uint8_t>
build_sfnt (const std::vector<uint8_t> &gsub)
{
  std::vector<uint8_t> out;
  const unsigned numTables = 1;

  /* Offset table */
  p32 (out, 0x00010000); /* sfnt version */
  p16 (out, numTables);
  p16 (out, 16);         /* searchRange */
  p16 (out, 0);          /* entrySelector */
  p16 (out, 0);          /* rangeShift */

  /* Table record (filled after we know offset). */
  size_t recordPos = out.size ();
  out.push_back ('G'); out.push_back ('S'); out.push_back ('U'); out.push_back ('B');
  p32 (out, 0); /* checksum */
  size_t offsetPos = out.size (); p32 (out, 0); /* offset placeholder */
  p32 (out, (uint32_t) gsub.size ()); /* length */

  /* Align table start to 4 bytes. */
  while (out.size () % 4) out.push_back (0);
  unsigned tableOffset = (unsigned) out.size ();
  out[offsetPos]     = (uint8_t) ((tableOffset >> 24) & 0xff);
  out[offsetPos + 1] = (uint8_t) ((tableOffset >> 16) & 0xff);
  out[offsetPos + 2] = (uint8_t) ((tableOffset >> 8) & 0xff);
  out[offsetPos + 3] = (uint8_t) (tableOffset & 0xff);
  (void) recordPos;

  out.insert (out.end (), gsub.begin (), gsub.end ());
  return out;
}

static void
run_subset (const uint8_t *font_data, size_t font_size,
            const hb_codepoint_t *text, int text_len,
            uint8_t flags)
{
  hb_blob_t *blob = hb_blob_create ((const char *) font_data, font_size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    hb_subset_input_set_drop_hints (input, flags & 1);
    hb_subset_input_set_retain_gids (input, (flags >> 2) & 1);

    /* Keep layout tables so the GSUB closure path actually runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    for (int i = 0; i < text_len; i++)
      hb_set_add (codepoints, text[i]);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Glyph set to drive closure over the chained context subtable. */
  const hb_codepoint_t text[] =
      { 0, 1, 2, 3, 4, 5, 6, 7, 'A', 'B', 'C' };
  uint8_t flags = size > 0 ? data[0] : 0;

  /* Route 1: our synthesised ChainContextSubst GSUB font (new dialect). */
  {
    std::vector<uint8_t> gsub = build_chaincontext_gsub (data, size);
    std::vector<uint8_t> sfnt = build_sfnt (gsub);
    run_subset (sfnt.data (), sfnt.size (),
                text, (int) (sizeof (text) / sizeof (text[0])), flags);
  }

  /* Route 2: also feed the raw fuzz bytes straight through hb_subset so the
   * seeded PoC (which was shaped for the subset fuzzer) still exercises the
   * closure path unchanged. */
  if (size)
    run_subset (data, size, text,
                (int) (sizeof (text) / sizeof (text[0])), flags);

  return 0;
}