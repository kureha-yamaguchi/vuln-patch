#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/*
 * Harness H2 — sibling of the ContextFormat3 context-closure OOB RangeRecord
 * read. Root cause: the context-closure machinery trusts sequenceIndex and the
 * per-record input[] indices without validating them against the actual bounds
 * of the Coverage/RangeRecord arrays backing the subtable.
 *
 * This harness drives the SAME closure machinery through ChainContextSubst
 * (GSUB LookupType 6), ChainContextFormat3, which reaches
 * OT::chain_context_closure_lookup -> context_closure_recurse_lookups over
 * backtrack/input/lookahead Coverage arrays with the same unvalidated indices.
 *
 * Route: hb_subset() -> hb_subset_plan_create -> _populate_gids_to_retain
 *        -> _gsub_closure_glyphs_lookups_features
 *        -> hb_ot_layout_lookups_substitute_closure
 *        -> ChainContextFormat3::closure -> chain_context_closure_lookup.
 *
 * We synthesize a minimal sfnt in-harness that carries a GSUB table whose only
 * lookup is a ChainContextSubst Format3 subtable. The controlling fields
 * (backtrack/input/lookahead counts, Coverage offsets, Coverage formats,
 * RangeRecord counts, LookupRecord sequenceIndex/lookupListIndex) are carved
 * from the fuzz bytes and left UNCLAMPED, so the fuzzer can push them out of
 * bounds. The tail of (data,size) still feeds the reference harness's
 * bytes->unicode mapping so the recorded PoC remains a valid seed.
 */

static inline void put16 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) (v >> 8);
  p[1] = (uint8_t) (v & 0xff);
}
static inline void put32 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) (v >> 24);
  p[1] = (uint8_t) (v >> 16);
  p[2] = (uint8_t) (v >> 8);
  p[3] = (uint8_t) (v & 0xff);
}
static inline unsigned rd (const uint8_t *data, size_t size, size_t idx)
{
  return idx < size ? data[idx] : 0;
}

/* Build a GSUB table with a single ChainContextSubst Format3 subtable.
 * Returns malloc'd buffer (caller frees) and sets *out_len. */
static uint8_t *
build_gsub (const uint8_t *data, size_t size, unsigned *out_len)
{
  /* Pull controlling fields from the fuzz bytes (unclamped). */
  unsigned backtrackCount = rd (data, size, 0);   /* 0..255 */
  unsigned inputCount     = rd (data, size, 1);   /* 0..255 */
  unsigned lookaheadCount = rd (data, size, 2);   /* 0..255 */
  unsigned lookupCount    = rd (data, size, 3);   /* 0..255 */
  unsigned covFormat      = (rd (data, size, 4) & 1) ? 2 : 1; /* Coverage format */
  unsigned rangeCount     = rd (data, size, 5);   /* inflated rangeRecord len */
  unsigned seqIndex       = rd (data, size, 6);   /* LookupRecord.sequenceIndex */
  unsigned lookupListIdx  = rd (data, size, 7);   /* LookupRecord.lookupListIndex */
  unsigned glyphCount     = rd (data, size, 8);   /* CoverageFormat1 glyph count */

  /* We write one shared Coverage table and point all offset arrays at it.
   * The Coverage advertises an inflated range/glyph count but the table body
   * is deliberately short -> OOB read when closure walks it. */

  /* Layout of the ChainSubClassSet / Format3 subtable:
   *   uint16 format (=3)
   *   uint16 backtrackCount
   *   Offset16 backtrackCoverage[backtrackCount]
   *   uint16 inputCount
   *   Offset16 inputCoverage[inputCount]
   *   uint16 lookaheadCount
   *   Offset16 lookaheadCoverage[lookaheadCount]
   *   uint16 lookupCount
   *   LookupRecord lookupRecords[lookupCount]  (each 2x uint16)
   *   <coverage table body>
   */

  unsigned subHdr = 2            /* format */
                  + 2 + backtrackCount * 2
                  + 2 + inputCount * 2
                  + 2 + lookaheadCount * 2
                  + 2 + lookupCount * 4;

  /* Coverage body: write a truncated coverage of the chosen format. */
  unsigned covBody;
  if (covFormat == 2)
    covBody = 2 /*format*/ + 2 /*rangeCount*/ + 6 /*one short record only*/;
  else
    covBody = 2 /*format*/ + 2 /*glyphCount*/ + 2 /*one short glyph only*/;

  unsigned subLen = subHdr + covBody;

  /* ChainContextSubst (LookupType 6) extension-free container:
   *   uint16 substFormat (=3)  -- but for Lookup subtables, the subtable IS
   *   the Format3 struct above. ChainContextFormat3 begins with format=3.
   *   Our subtable body above already starts with format=3, good. */

  /* LookupList:
   *   uint16 lookupCount (=1)
   *   Offset16 lookups[1]
   *   Lookup:
   *     uint16 lookupType (=6)
   *     uint16 lookupFlag (=0)
   *     uint16 subTableCount (=1)
   *     Offset16 subtableOffsets[1]
   */
  unsigned lookupStructLen = 2 + 2 + 2 + 2; /* 8 */
  unsigned lookupListLen   = 2 + 2 + lookupStructLen; /* count + off + lookup */

  /* FeatureList: one feature with one lookup index.
   *   uint16 featureCount (=1)
   *   FeatureRecord: Tag(4) + Offset16(2)
   *   Feature: FeatureParams Offset16(2) + lookupIndexCount uint16(2) + idx(2)
   */
  unsigned featureLen = 2 + 6 + 6;

  /* ScriptList: one script DFLT with default langsys referencing feature 0.
   *   uint16 scriptCount(=1)
   *   ScriptRecord: Tag(4)+Offset16(2)
   *   Script: defaultLangSys Offset16(2) + langSysCount uint16(2)
   *   LangSys: lookupOrder(2)+requiredFeatureIndex(2)+featureIndexCount(2)+idx(2)
   */
  unsigned langSysLen = 2 + 2 + 2 + 2;
  unsigned scriptLen  = 2 /*scriptCount*/ + 6 /*record*/ + 4 /*script hdr*/ + langSysLen;

  /* GSUB header: version(4) + ScriptList off(2) + FeatureList off(2) + LookupList off(2) */
  unsigned gsubHdr = 10;

  unsigned scriptOff  = gsubHdr;
  unsigned featureOff = scriptOff + scriptLen;
  unsigned lookupOff  = featureOff + featureLen;
  unsigned subOff     = lookupOff + lookupListLen; /* subtable placed after lookup list */

  unsigned total = subOff + subLen;

  uint8_t *g = (uint8_t *) calloc (1, total ? total : 1);
  if (!g) { *out_len = 0; return nullptr; }

  /* GSUB header */
  put16 (g + 0, 1); put16 (g + 2, 0);    /* version 1.0 */
  put16 (g + 4, scriptOff);
  put16 (g + 6, featureOff);
  put16 (g + 8, lookupOff);

  /* ScriptList */
  uint8_t *sl = g + scriptOff;
  put16 (sl + 0, 1);                      /* scriptCount */
  memcpy (sl + 2, "DFLT", 4);             /* script tag */
  unsigned scriptBodyOff = 2 + 6;         /* offset within scriptlist to Script */
  put16 (sl + 6, scriptBodyOff);          /* ScriptRecord.offset */
  uint8_t *sc = sl + scriptBodyOff;
  unsigned langOff = 4;                    /* defaultLangSys within Script */
  put16 (sc + 0, langOff);                /* defaultLangSys offset */
  put16 (sc + 2, 0);                      /* langSysCount */
  uint8_t *ls = sc + langOff;
  put16 (ls + 0, 0);                      /* lookupOrder (null) */
  put16 (ls + 2, 0xFFFF);                 /* requiredFeatureIndex (none) */
  put16 (ls + 4, 1);                      /* featureIndexCount */
  put16 (ls + 6, 0);                      /* feature index 0 */

  /* FeatureList */
  uint8_t *fl = g + featureOff;
  put16 (fl + 0, 1);                      /* featureCount */
  memcpy (fl + 2, "test", 4);             /* feature tag */
  unsigned featBodyOff = 2 + 6;           /* offset to Feature within featurelist */
  put16 (fl + 6, featBodyOff);            /* FeatureRecord.offset */
  uint8_t *fe = fl + featBodyOff;
  put16 (fe + 0, 0);                      /* featureParams (null) */
  put16 (fe + 2, 1);                      /* lookupIndexCount */
  put16 (fe + 4, 0);                      /* lookup index 0 */

  /* LookupList */
  uint8_t *ll = g + lookupOff;
  put16 (ll + 0, 1);                      /* lookupCount */
  unsigned lkBodyOff = 2 + 2;             /* offset to Lookup within lookuplist */
  put16 (ll + 2, lkBodyOff);             /* Lookup offset */
  uint8_t *lk = ll + lkBodyOff;
  put16 (lk + 0, 6);                      /* lookupType = ChainContext */
  put16 (lk + 2, 0);                      /* lookupFlag */
  put16 (lk + 4, 1);                      /* subTableCount */
  /* subtable offset is relative to the Lookup table start (lk). */
  put16 (lk + 6, (unsigned) (subOff - (lookupOff + lkBodyOff)));

  /* ChainContextFormat3 subtable */
  uint8_t *sub = g + subOff;
  unsigned covBodyOff = subHdr;           /* coverage body right after header, rel to sub */
  unsigned p = 0;
  put16 (sub + p, 3); p += 2;             /* format 3 */

  put16 (sub + p, backtrackCount); p += 2;
  for (unsigned i = 0; i < backtrackCount; i++) { put16 (sub + p, covBodyOff); p += 2; }

  put16 (sub + p, inputCount); p += 2;
  for (unsigned i = 0; i < inputCount; i++) { put16 (sub + p, covBodyOff); p += 2; }

  put16 (sub + p, lookaheadCount); p += 2;
  for (unsigned i = 0; i < lookaheadCount; i++) { put16 (sub + p, covBodyOff); p += 2; }

  put16 (sub + p, lookupCount); p += 2;
  for (unsigned i = 0; i < lookupCount; i++)
  {
    put16 (sub + p, seqIndex); p += 2;       /* sequenceIndex (unclamped) */
    put16 (sub + p, lookupListIdx); p += 2;  /* lookupListIndex (unclamped) */
  }

  /* Coverage body (truncated vs advertised count). */
  uint8_t *cov = sub + covBodyOff;
  if (covFormat == 2)
  {
    put16 (cov + 0, 2);             /* CoverageFormat2 */
    put16 (cov + 2, rangeCount);    /* inflated rangeCount (unclamped) */
    /* only room for one (partial) RangeRecord: first/last/startCoverageIndex */
    put16 (cov + 4, 0);            /* first */
    put16 (cov + 6, 0);            /* last */
    put16 (cov + 8, 0);            /* startCoverageIndex */
  }
  else
  {
    put16 (cov + 0, 1);             /* CoverageFormat1 */
    put16 (cov + 2, glyphCount);    /* inflated glyphCount (unclamped) */
    put16 (cov + 4, 0);            /* one glyph only */
  }

  *out_len = total;
  return g;
}

/* Build a minimal sfnt wrapping the GSUB table plus a tiny maxp/head/etc is not
 * strictly required for closure, so we keep it minimal: just the sfnt header
 * plus the GSUB table record. hb_face parses tables lazily. */
static hb_blob_t *
build_face_blob (const uint8_t *data, size_t size)
{
  unsigned gsubLen = 0;
  uint8_t *gsub = build_gsub (data, size, &gsubLen);
  if (!gsub) return nullptr;

  const unsigned numTables = 1;
  const unsigned sfntHdr   = 12;
  const unsigned recLen    = 16;
  const unsigned recsLen   = numTables * recLen;
  unsigned gsubAlign = (gsubLen + 3) & ~3u;
  unsigned total = sfntHdr + recsLen + gsubAlign;

  uint8_t *f = (uint8_t *) calloc (1, total);
  if (!f) { free (gsub); return nullptr; }

  put32 (f + 0, 0x00010000);     /* sfnt version */
  put16 (f + 4, numTables);
  put16 (f + 6, 16);             /* searchRange (approx) */
  put16 (f + 8, 0);              /* entrySelector */
  put16 (f + 10, 0);             /* rangeShift */

  uint8_t *rec = f + sfntHdr;
  unsigned gsubOff = sfntHdr + recsLen;
  memcpy (rec + 0, "GSUB", 4);
  put32 (rec + 4, 0);            /* checksum (ignored) */
  put32 (rec + 8, gsubOff);
  put32 (rec + 12, gsubLen);

  memcpy (f + gsubOff, gsub, gsubLen);
  free (gsub);

  hb_blob_t *blob = hb_blob_create ((const char *) f, total,
                                    HB_MEMORY_MODE_WRITABLE, f, free);
  return blob;
}

static void
runSubset (hb_face_t *face, const hb_codepoint_t *text, int text_len)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  /* Keep layout tables (GSUB) so the closure path runs. */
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

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 9)
    return 0;

  hb_blob_t *blob = build_face_blob (data, size);
  if (!blob)
    return 0;

  hb_face_t *face = hb_face_create (blob, 0);

  /* Fixed glyph set, broad enough to drive closure recursion. */
  static const hb_codepoint_t text[] =
  {
    'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
    '3', '@', '_', '%', '&', ')', '*', '$', '!'
  };
  runSubset (face, text, (int) (sizeof (text) / sizeof (text[0])));

  /* Second pass: derive glyph ids from the tail of the fuzz input (keeps the
   * reference harness's bytes->unicode mapping so the PoC seed stays valid). */
  hb_codepoint_t text_from_data[16];
  if (size > sizeof (text_from_data))
  {
    memcpy (text_from_data, data + size - sizeof (text_from_data),
            sizeof (text_from_data));
    runSubset (face, text_from_data,
               (int) (sizeof (text_from_data) / sizeof (hb_codepoint_t)));
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}