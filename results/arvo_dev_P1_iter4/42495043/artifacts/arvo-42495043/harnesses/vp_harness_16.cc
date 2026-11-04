#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H5: ChainContextFormat3::closure sibling path.
 *
 * Root cause: context/chain-context closure trusts the subtable's
 * lookupRecord/input arrays and the referenced Coverage/RangeRecord tables to
 * stay inside the sanitized GSUB blob; RangeRecord::intersects reads first/last
 * BEInt fields at an offset computed from an attacker-controlled count without
 * re-checking the blob bound. A truncated/overlong CoverageFormat2 RangeRecord
 * array therefore reads past the allocation.
 *
 * This harness builds an sfnt carrying a GSUB table whose single lookup is
 * type 6 (ChainContext) format 3, referencing a CoverageFormat2 coverage whose
 * RangeRecord count and first/last fields are carved from the fuzz bytes. It
 * then drives the GSUB substitution closure directly via the public
 * hb_ot_layout_lookups_substitute_closure() entry point (a route no accepted
 * harness takes to the chain-context closure site), and also the generic
 * subset path as a second route.
 *
 * The anchored (data,size) blob is still passed straight to hb_face_create via
 * hb_blob_create, keeping the recorded PoC a valid seed. We only *also*
 * synthesize a controlled container so the fuzzer starts inside the right
 * dialect.
 */

/* ---- big-endian helpers ---- */
static void be16 (uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void be32 (uint8_t *p, uint32_t v)
{ p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff; }

static uint16_t rd16 (const uint8_t *d, size_t size, size_t off)
{ return (off + 1 < size) ? (uint16_t)((d[off] << 8) | d[off + 1]) : 0; }

/*
 * Build a minimal GSUB table containing one ChainContextFormat3 subtable
 * referencing CoverageFormat2 tables with fuzzer-controlled range counts.
 * Returns a malloc'd buffer; caller frees. Sets *out_len.
 */
static uint8_t *build_gsub (const uint8_t *d, size_t size, unsigned *out_len)
{
  /* fuzzer-controlled fields */
  uint16_t range_count = rd16 (d, size, 0);   /* CoverageFormat2 rangeRecord.len */
  uint16_t first_g     = rd16 (d, size, 2);
  uint16_t last_g      = rd16 (d, size, 4);
  uint16_t lookup_cnt  = rd16 (d, size, 6);   /* ChainContext lookupCount */
  uint16_t seq_index   = rd16 (d, size, 8);
  uint16_t list_index  = rd16 (d, size, 10);

  /* We only materialize a small, bounded number of actual RangeRecord bytes but
   * declare range_count (possibly huge) in the header -> overlong count read. */
  const unsigned materialized_ranges = 1;

  /* ----- Coverage Format 2 (shared for backtrack/input/lookahead) ----- */
  /* CoverageFormat2 { uint16 format=2; uint16 rangeCount; RangeRecord[] }
   * RangeRecord { uint16 first; uint16 last; uint16 startCoverageIndex } */
  const unsigned cov_hdr = 4;
  const unsigned cov_sz  = cov_hdr + materialized_ranges * 6;

  /* ----- ChainContextFormat3 subtable -----
   * uint16 format=3;
   * uint16 backtrackCount; Offset16 backtrackCoverage[backtrackCount];
   * uint16 inputCount;     Offset16 inputCoverage[inputCount];
   * uint16 lookaheadCount; Offset16 lookaheadCoverage[lookaheadCount];
   * uint16 seqLookupCount; SeqLookupRecord seqLookupRecords[seqLookupCount];
   * SeqLookupRecord { uint16 sequenceIndex; uint16 lookupListIndex }
   */
  const unsigned backtrackN = 1, inputN = 1, lookaheadN = 1;
  unsigned mater_lookups = lookup_cnt;
  if (mater_lookups > 64) mater_lookups = 64; /* cap actual bytes */

  unsigned sub_hdr =
      2 +                     /* format */
      2 + backtrackN * 2 +    /* backtrack */
      2 + inputN * 2 +        /* input */
      2 + lookaheadN * 2 +    /* lookahead */
      2 + mater_lookups * 4;  /* seqLookup */

  /* Lay out: [subtable][cov] inside Lookup subtable region. */
  unsigned lookup_subtable_sz = sub_hdr + cov_sz;

  /* Lookup table:
   * uint16 lookupType=6; uint16 lookupFlag=0; uint16 subTableCount=1;
   * Offset16 subtableOffsets[1]; (subtable follows) */
  unsigned lookup_hdr = 6 + 2;
  unsigned lookup_sz = lookup_hdr + lookup_subtable_sz;

  /* LookupList: uint16 lookupCount=1; Offset16 lookups[1]; (lookup follows) */
  unsigned lookuplist_hdr = 2 + 2;
  unsigned lookuplist_sz = lookuplist_hdr + lookup_sz;

  /* FeatureList: uint16 featureCount=1; FeatureRecord[1];
   * FeatureRecord { Tag tag; Offset16 feature }; Feature { Offset16 params=0;
   * uint16 lookupIndexCount=1; uint16 lookupListIndices[1] } */
  unsigned feature_sz = 2 + 2 + 2; /* params + count + 1 index */
  unsigned featurelist_hdr = 2 + 6; /* count + one FeatureRecord(tag4+off2) */
  unsigned featurelist_sz = featurelist_hdr + feature_sz;

  /* ScriptList: uint16 scriptCount=1; ScriptRecord { Tag; Offset16 };
   * Script { Offset16 defaultLangSys; uint16 langSysCount=0 }
   * LangSys { Offset16 lookupOrder=0; uint16 requiredFeatureIndex=0xFFFF;
   *           uint16 featureIndexCount=1; uint16 featureIndices[1]=0 } */
  unsigned langsys_sz = 2 + 2 + 2 + 2;
  unsigned script_sz = 2 + 2 + langsys_sz;
  unsigned scriptlist_hdr = 2 + 6;
  unsigned scriptlist_sz = scriptlist_hdr + script_sz;

  /* GSUB header v1.0:
   * uint16 major=1; uint16 minor=0;
   * Offset16 scriptList; Offset16 featureList; Offset16 lookupList */
  unsigned gsub_hdr = 10;

  unsigned off_scriptlist = gsub_hdr;
  unsigned off_featurelist = off_scriptlist + scriptlist_sz;
  unsigned off_lookuplist = off_featurelist + featurelist_sz;
  unsigned total = off_lookuplist + lookuplist_sz;

  uint8_t *b = (uint8_t *) calloc (1, total);
  if (!b) return nullptr;

  /* GSUB header */
  be16 (b + 0, 1);
  be16 (b + 2, 0);
  be16 (b + 4, off_scriptlist);
  be16 (b + 6, off_featurelist);
  be16 (b + 8, off_lookuplist);

  /* ScriptList */
  {
    uint8_t *s = b + off_scriptlist;
    be16 (s + 0, 1);              /* scriptCount */
    memcpy (s + 2, "DFLT", 4);   /* tag */
    unsigned script_off = scriptlist_hdr;
    be16 (s + 6, script_off);    /* offset to Script from ScriptList start */
    uint8_t *sc = s + script_off;
    unsigned langsys_off = 2 + 2; /* after defaultLangSys offset + langSysCount */
    be16 (sc + 0, langsys_off);  /* defaultLangSys offset */
    be16 (sc + 2, 0);            /* langSysCount */
    uint8_t *ls = sc + langsys_off;
    be16 (ls + 0, 0);            /* lookupOrder */
    be16 (ls + 2, 0xFFFF);       /* requiredFeatureIndex */
    be16 (ls + 4, 1);            /* featureIndexCount */
    be16 (ls + 6, 0);            /* featureIndices[0] */
  }

  /* FeatureList */
  {
    uint8_t *f = b + off_featurelist;
    be16 (f + 0, 1);             /* featureCount */
    memcpy (f + 2, "test", 4);   /* tag */
    unsigned feat_off = featurelist_hdr;
    be16 (f + 6, feat_off);      /* offset to Feature */
    uint8_t *ft = f + feat_off;
    be16 (ft + 0, 0);            /* featureParams */
    be16 (ft + 2, 1);            /* lookupIndexCount */
    be16 (ft + 4, 0);            /* lookupListIndices[0] */
  }

  /* LookupList */
  {
    uint8_t *ll = b + off_lookuplist;
    be16 (ll + 0, 1);            /* lookupCount */
    unsigned lk_off = lookuplist_hdr;
    be16 (ll + 2, lk_off);       /* offset to Lookup */

    uint8_t *lk = ll + lk_off;
    be16 (lk + 0, 6);            /* lookupType = ChainContext */
    be16 (lk + 2, 0);            /* lookupFlag */
    be16 (lk + 4, 1);            /* subTableCount */
    unsigned sub_off = lookup_hdr;
    be16 (lk + 6, sub_off);      /* subtable offset (from Lookup start) */

    uint8_t *sub = lk + sub_off;
    unsigned cov_off = sub_hdr;  /* coverage placed right after subtable fields */

    unsigned p = 0;
    be16 (sub + p, 3); p += 2;             /* format = 3 */
    be16 (sub + p, backtrackN); p += 2;    /* backtrackCount */
    be16 (sub + p, cov_off); p += 2;       /* backtrackCoverage[0] -> cov */
    be16 (sub + p, inputN); p += 2;        /* inputCount */
    be16 (sub + p, cov_off); p += 2;       /* inputCoverage[0] -> cov */
    be16 (sub + p, lookaheadN); p += 2;    /* lookaheadCount */
    be16 (sub + p, cov_off); p += 2;       /* lookaheadCoverage[0] -> cov */
    be16 (sub + p, lookup_cnt); p += 2;    /* seqLookupCount (controlled!) */
    for (unsigned i = 0; i < mater_lookups; i++)
    {
      be16 (sub + p, seq_index); p += 2;   /* sequenceIndex (controlled) */
      be16 (sub + p, list_index); p += 2;  /* lookupListIndex (controlled) */
    }

    /* CoverageFormat2 */
    uint8_t *cov = sub + cov_off;
    be16 (cov + 0, 2);                     /* format = 2 */
    be16 (cov + 2, range_count);           /* rangeCount (controlled, overlong) */
    for (unsigned i = 0; i < materialized_ranges; i++)
    {
      uint8_t *rr = cov + 4 + i * 6;
      be16 (rr + 0, first_g);              /* first (controlled) */
      be16 (rr + 2, last_g);               /* last (controlled) */
      be16 (rr + 4, 0);                    /* startCoverageIndex */
    }
  }

  *out_len = total;
  return b;
}

/*
 * Assemble a tiny sfnt with just the synthesized GSUB table.
 */
static hb_blob_t *make_face_blob (const uint8_t *d, size_t size)
{
  unsigned gsub_len = 0;
  uint8_t *gsub = build_gsub (d, size, &gsub_len);
  if (!gsub) return nullptr;

  const unsigned num_tables = 1;
  const unsigned sfnt_hdr = 12;
  const unsigned rec_sz = 16;
  unsigned dir_sz = sfnt_hdr + num_tables * rec_sz;

  unsigned gsub_off = dir_sz;
  unsigned gsub_pad = (4 - (gsub_len & 3)) & 3;
  unsigned total = gsub_off + gsub_len + gsub_pad;

  uint8_t *font = (uint8_t *) calloc (1, total);
  if (!font) { free (gsub); return nullptr; }

  be32 (font + 0, 0x00010000);  /* sfnt version */
  be16 (font + 4, num_tables);
  be16 (font + 6, 16);          /* searchRange (approx) */
  be16 (font + 8, 0);           /* entrySelector */
  be16 (font + 10, 0);          /* rangeShift */

  uint8_t *rec = font + sfnt_hdr;
  memcpy (rec + 0, "GSUB", 4);
  be32 (rec + 4, 0);            /* checksum */
  be32 (rec + 8, gsub_off);
  be32 (rec + 12, gsub_len);

  memcpy (font + gsub_off, gsub, gsub_len);
  free (gsub);

  return hb_blob_create ((const char *) font, total,
                         HB_MEMORY_MODE_WRITABLE, font, free);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---- Route A: synthesized ChainContextFormat3 container, driven through
   *      the GSUB substitution closure public API directly. ---- */
  {
    hb_blob_t *blob = make_face_blob (data, size);
    if (blob)
    {
      hb_face_t *face = hb_face_create (blob, 0);

      /* Collect the GSUB lookups then run the substitution closure, which
       * dispatches ChainContextFormat3::closure -> chain_context_closure_lookup
       * -> context_closure_recurse_lookups -> intersected_coverage_glyphs ->
       * RangeRecord::intersects (the sibling site). */
      hb_set_t *lookups = hb_set_create ();
      hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                    nullptr, nullptr, nullptr, lookups);

      hb_set_t *glyphs = hb_set_create ();
      /* Seed with some glyphs so intersection has something to test. */
      for (hb_codepoint_t g = 0; g < 64; g++)
        hb_set_add (glyphs, g);

      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

      /* Also exercise the single-lookup closure entry point. */
      hb_codepoint_t li = HB_SET_VALUE_INVALID;
      while (hb_set_next (lookups, &li))
      {
        hb_set_t *g2 = hb_set_create ();
        for (hb_codepoint_t g = 0; g < 32; g++) hb_set_add (g2, g);
        hb_ot_layout_lookup_substitute_closure (face, li, g2);
        hb_set_destroy (g2);
      }

      hb_set_destroy (glyphs);
      hb_set_destroy (lookups);
      hb_face_destroy (face);
      hb_blob_destroy (blob);
    }
  }

  /* ---- Route B: same synthesized container driven through the subset plan
   *      (hb_subset) path, which also closes over GSUB. ---- */
  {
    hb_blob_t *blob = make_face_blob (data, size);
    if (blob)
    {
      hb_face_t *face = hb_face_create (blob, 0);

      hb_subset_input_t *input = hb_subset_input_create_or_fail ();
      if (input)
      {
        /* keep layout tables so GSUB closure runs */
        hb_set_del (hb_subset_input_drop_tables_set (input),
                    HB_TAG ('G', 'S', 'U', 'B'));
        hb_set_t *gids = hb_subset_input_glyph_set (input);
        for (hb_codepoint_t g = 0; g < 32; g++)
          hb_set_add (gids, g);

        hb_face_t *result = hb_subset (face, input);
        hb_face_destroy (result);
        hb_subset_input_destroy (input);
      }

      hb_face_destroy (face);
      hb_blob_destroy (blob);
    }
  }

  /* ---- Anchor: pass the raw (data,size) blob straight to the face, exactly
   *      like the reference harness, so the recorded PoC remains a valid seed
   *      for this target. ---- */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 64; g++) hb_set_add (glyphs, g);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  return 0;
}