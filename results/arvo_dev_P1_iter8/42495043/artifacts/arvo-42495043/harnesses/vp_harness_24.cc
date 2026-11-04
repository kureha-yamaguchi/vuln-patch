#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

#include <cstdint>
#include <cstddef>

/* Helpers that write big-endian values at an explicit position in a buffer.
 * We build a GSUB table whose single lookup is LookupType 6 (ChainContextSubst)
 * using ChainContext Format 3, with backtrack/input/lookahead Coverage offset
 * arrays and a LookupRecord array.  The counts, the Coverage tables and the
 * LookupRecord sequenceIndex/lookupListIndex are spliced from the fuzz bytes
 * so the fuzzer drives them without clamping.
 *
 * This reaches OT::chain_context_closure_lookup -> intersected_coverage_glyphs
 * over CoverageFormat2 RangeRecord arrays (sibling H2 of the Context/Format3
 * root cause).
 */

static void w16 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) ((v >> 8) & 0xff);
  p[1] = (uint8_t) (v & 0xff);
}
static void w32 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) ((v >> 24) & 0xff);
  p[1] = (uint8_t) ((v >> 16) & 0xff);
  p[2] = (uint8_t) ((v >> 8) & 0xff);
  p[3] = (uint8_t) (v & 0xff);
}

/* Build a sfnt with a GSUB table containing a ChainContextSubst Format3 lookup.
 * Returns malloc'd buffer (caller frees) and sets *out_len. */
static uint8_t *build_font (const uint8_t *data, size_t size, unsigned *out_len)
{
  /* We need some fuzz bytes to feed into the variable fields. */
  if (size < 32) return nullptr;

  /* ---- Build the GSUB table body ---- */
  /* Layout (offsets relative to start of GSUB):
   *   0 : GSUB header (version 1.0, scriptList, featureList, lookupList offsets)
   *   scriptList
   *   featureList
   *   lookupList -> 1 lookup (type 6) -> 1 subtable (ChainContext Format3)
   *   Coverage tables (CoverageFormat2, deliberately truncatable)
   */

  uint8_t gsub[512];
  memset (gsub, 0, sizeof (gsub));
  unsigned pos = 0;

  /* GSUB header: 2 (major) 2 (minor) 2 (script off) 2 (feature off) 2 (lookup off) */
  unsigned hdr = pos;
  w16 (gsub + hdr + 0, 1);   /* majorVersion */
  w16 (gsub + hdr + 2, 0);   /* minorVersion */
  /* offsets filled below */
  pos += 10;

  /* ScriptList: minimal, 1 script "DFLT" -> langsys referencing feature 0 */
  unsigned scriptList = pos;
  w16 (gsub + scriptList + 0, 1); /* scriptCount */
  memcpy (gsub + scriptList + 2, "DFLT", 4);
  unsigned scriptRecOff = 6; /* offset to Script from ScriptList */
  w16 (gsub + scriptList + 6, scriptRecOff + 2); /* offset placeholder below */
  /* Script table */
  unsigned script = scriptList + 8;
  w16 (gsub + script + 0, 4); /* defaultLangSys offset */
  w16 (gsub + script + 2, 0); /* langSysCount */
  /* fix script record offset */
  w16 (gsub + scriptList + 6, (unsigned) (script - scriptList));
  /* LangSys table */
  unsigned langsys = script + 4;
  w16 (gsub + langsys + 0, 0);      /* lookupOrderOffset */
  w16 (gsub + langsys + 2, 0xFFFF); /* requiredFeatureIndex = none */
  w16 (gsub + langsys + 4, 1);      /* featureIndexCount */
  w16 (gsub + langsys + 6, 0);      /* featureIndices[0] = 0 */
  pos = langsys + 8;

  /* FeatureList: 1 feature referencing lookup 0 */
  unsigned featureList = pos;
  w16 (gsub + featureList + 0, 1); /* featureCount */
  memcpy (gsub + featureList + 2, "test", 4);
  /* feature record offset filled below */
  unsigned feature = featureList + 8;
  w16 (gsub + featureList + 6, (unsigned) (feature - featureList));
  w16 (gsub + feature + 0, 0); /* featureParams */
  w16 (gsub + feature + 2, 1); /* lookupIndexCount */
  w16 (gsub + feature + 4, 0); /* lookupListIndices[0] = 0 */
  pos = feature + 6;

  /* LookupList: 1 lookup */
  unsigned lookupList = pos;
  w16 (gsub + lookupList + 0, 1); /* lookupCount */
  /* lookup offset filled below */
  unsigned lookup = lookupList + 4;
  w16 (gsub + lookupList + 2, (unsigned) (lookup - lookupList));

  /* Lookup table: type 6 (ChainContextSubst) */
  w16 (gsub + lookup + 0, 6); /* lookupType = 6 */
  w16 (gsub + lookup + 2, 0); /* lookupFlag */
  w16 (gsub + lookup + 4, 1); /* subTableCount */
  /* subtable offset filled below */
  unsigned subtable = lookup + 8;
  w16 (gsub + lookup + 6, (unsigned) (subtable - lookup));

  /* ---- ChainContextSubst Format3 subtable ----
   * uint16 format = 3
   * uint16 backtrackGlyphCount
   * Offset16 backtrackCoverageOffsets[backtrackGlyphCount]
   * uint16 inputGlyphCount
   * Offset16 inputCoverageOffsets[inputGlyphCount]
   * uint16 lookaheadGlyphCount
   * Offset16 lookaheadCoverageOffsets[lookaheadGlyphCount]
   * uint16 seqLookupCount
   * SequenceLookupRecord seqLookupRecords[seqLookupCount]  (uint16 seqIndex, uint16 lookupListIndex)
   */

  /* Carve fuzzer-controlled counts and values. */
  unsigned backtrackCount = data[0] & 0x03;         /* 0..3 */
  unsigned inputCount     = (data[1] & 0x03) + 1;   /* 1..4 */
  unsigned lookaheadCount = data[2] & 0x03;         /* 0..3 */
  unsigned seqCount       = (data[3] & 0x03) + 1;   /* 1..4 */
  /* sequenceIndex left entirely to the fuzzer (incl. == inputCount / > inputCount) */
  unsigned seqIndex       = data[4];                /* full byte range */
  unsigned lookupIdx      = data[5] & 0x01;         /* 0 or 1 (invalid=1) */

  unsigned sp = subtable;
  w16 (gsub + sp, 3); sp += 2; /* format 3 */

  /* backtrack */
  w16 (gsub + sp, backtrackCount); sp += 2;
  unsigned backtrackOffPos = sp;
  sp += 2 * backtrackCount;
  /* input */
  w16 (gsub + sp, inputCount); sp += 2;
  unsigned inputOffPos = sp;
  sp += 2 * inputCount;
  /* lookahead */
  w16 (gsub + sp, lookaheadCount); sp += 2;
  unsigned lookaheadOffPos = sp;
  sp += 2 * lookaheadCount;
  /* seqLookupRecords */
  w16 (gsub + sp, seqCount); sp += 2;
  for (unsigned i = 0; i < seqCount; i++)
  {
    /* vary seqIndex per record so the fuzzer can hit the off-by-one edge */
    unsigned si = (i == 0) ? seqIndex : (data[(6 + i) % 32] % (inputCount + 2));
    w16 (gsub + sp, si); sp += 2;
    w16 (gsub + sp, lookupIdx); sp += 2;
  }

  /* Now the Coverage tables.  We place one CoverageFormat2 and make all the
   * coverage offset slots point at it; its rangeCount is fuzzer-controlled and
   * deliberately may exceed the real extent (the sibling OOB). */
  unsigned covBase = sp;

  /* CoverageFormat2:
   *   uint16 format = 2
   *   uint16 rangeCount
   *   RangeRecord rangeRecords[rangeCount] (uint16 start, uint16 end, uint16 startCoverageIndex)
   * We write only ONE real RangeRecord but claim rangeCount from the fuzzer,
   * so RangeRecord::intersects reads past the sanitized extent. */
  unsigned claimedRangeCount = (data[7] & 0x0f) + 1; /* 1..16, often > actual */
  w16 (gsub + covBase + 0, 2);                 /* format 2 */
  w16 (gsub + covBase + 2, claimedRangeCount); /* inflated rangeCount */
  /* one real range record */
  unsigned rr = covBase + 4;
  w16 (gsub + rr + 0, 'A');  /* first */
  w16 (gsub + rr + 2, 'Z');  /* last */
  w16 (gsub + rr + 4, 0);    /* startCoverageIndex */
  unsigned covOff = covBase; /* offset relative to subtable */
  /* The table physically ends here (only one record present); any additional
   * records claimed by claimedRangeCount sit past the sanitized blob. */
  unsigned gsubEnd = rr + 6;

  /* Point every coverage offset at the single CoverageFormat2 (relative to
   * the subtable start). */
  unsigned covRel = covOff - subtable;
  for (unsigned i = 0; i < backtrackCount; i++) w16 (gsub + backtrackOffPos + 2*i, covRel);
  for (unsigned i = 0; i < inputCount; i++)     w16 (gsub + inputOffPos + 2*i, covRel);
  for (unsigned i = 0; i < lookaheadCount; i++) w16 (gsub + lookaheadOffPos + 2*i, covRel);

  /* Fill GSUB header offsets. */
  w16 (gsub + hdr + 4, scriptList);
  w16 (gsub + hdr + 6, featureList);
  w16 (gsub + hdr + 8, lookupList);

  unsigned gsub_len = gsubEnd;

  /* ---- Wrap GSUB in a minimal sfnt ---- */
  const unsigned num_tables = 1;
  const unsigned sfnt_hdr = 12;
  const unsigned rec = 16 * num_tables;
  unsigned gsub_off = sfnt_hdr + rec;
  unsigned gsub_off_aligned = (gsub_off + 3) & ~3u;
  unsigned total = gsub_off_aligned + ((gsub_len + 3) & ~3u);

  uint8_t *font = (uint8_t *) malloc (total);
  if (!font) return nullptr;
  memset (font, 0, total);

  /* sfnt header */
  w32 (font + 0, 0x00010000);  /* version */
  w16 (font + 4, num_tables);  /* numTables */
  w16 (font + 6, 16);          /* searchRange */
  w16 (font + 8, 0);           /* entrySelector */
  w16 (font + 10, 0);          /* rangeShift */

  /* table record: GSUB */
  unsigned r = sfnt_hdr;
  memcpy (font + r + 0, "GSUB", 4);
  w32 (font + r + 4, 0);                 /* checksum */
  w32 (font + r + 8, gsub_off_aligned);  /* offset */
  w32 (font + r + 12, gsub_len);         /* length */

  memcpy (font + gsub_off_aligned, gsub, gsub_len);

  *out_len = total;
  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  unsigned font_len = 0;
  uint8_t *font = build_font (data, size, &font_len);
  if (!font) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) font, font_len,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Route in via the subset closure path, which drives
   * _gsub_closure_glyphs_lookups_features -> hb_ot_layout_lookups_substitute_closure
   * -> ChainContextSubst(type 6) Format3 closure -> chain_context_closure_lookup. */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* Keep layout tables (do NOT drop GSUB) so the closure runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    /* Add the glyphs our coverage RangeRecord covers so the closure actually
     * enters the recurse path instead of short-circuiting. */
    for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
      hb_set_add (codepoints, cp);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  free (font);

  return 0;
}