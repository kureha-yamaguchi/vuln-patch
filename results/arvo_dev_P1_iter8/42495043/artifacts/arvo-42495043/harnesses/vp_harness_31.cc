#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "hb-subset.h"

/* Public headers for the layout-closure entry points we want to exercise. */
#include "hb-ot.h"
#include "hb-ot-layout.h"

/* ---- big-endian helpers for building a synthetic SFNT ---- */
static void put16 (uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put32 (uint8_t *p, uint32_t v) {
  p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/*
 * Build a minimal SFNT containing a single GSUB table whose only lookup is a
 * Context (LookupType 5) with a ContextFormat3 subtable. The subtable's
 * glyphCount (inputCount) Coverage offsets all point at a *CoverageFormat1*
 * (glyph array) Coverage table whose glyphCount field is attacker-controlled
 * and can exceed the sanitized table extent -> drives
 * OT::intersected_coverage_glyphs (CoverageFormat1) out of bounds.
 *
 * The fuzzer owns: inputCount, the CoverageFormat1 glyphCount, the glyph array
 * entries, and the LookupRecord sequenceIndex / lookupListIndex.
 */
static hb_blob_t *build_gsub_face (const uint8_t *data, size_t size)
{
  /* Carve controlling fields from the fuzz input. */
  uint16_t inputCount    = 1;
  uint16_t covGlyphCount = 1;
  uint16_t seqIndex      = 0;
  uint16_t lookupIndex   = 0;
  uint16_t g0 = 'A', g1 = 'B', g2 = 'C';

  if (size >= 12)
  {
    inputCount    = (uint16_t) ((data[0] << 8) | data[1]);
    covGlyphCount = (uint16_t) ((data[2] << 8) | data[3]);
    seqIndex      = (uint16_t) ((data[4] << 8) | data[5]);
    lookupIndex   = (uint16_t) ((data[6] << 8) | data[7]);
    g0 = (uint16_t) ((data[8]  << 8) | data[9]);
    g1 = (uint16_t) ((data[10] << 8) | data[11]);
    if (size >= 14) g2 = (uint16_t) ((data[12] << 8) | data[13]);
  }

  /* Keep inputCount small so the container stays compact but still allow the
   * off-by-one / OOB regime (do NOT clamp to a trivially safe value). */
  if (inputCount > 8) inputCount = (uint16_t) (inputCount % 9);
  if (inputCount == 0) inputCount = 1;

  /* ---------- Build the CoverageFormat1 table ----------
   * coverageFormat (u16) = 1
   * glyphCount     (u16) = covGlyphCount  (attacker-controlled; may be huge)
   * glyphArray     (u16 * actual stored)  -- we only physically store a few,
   *   so when glyphCount is inflated the reader walks past the blob extent.
   */
  const unsigned stored_glyphs = 3;
  uint8_t cov[4 + 2 * stored_glyphs];
  put16 (cov + 0, 1);              /* format 1 */
  put16 (cov + 2, covGlyphCount);  /* inflated count possible */
  put16 (cov + 4, g0);
  put16 (cov + 6, g1);
  put16 (cov + 8, g2);
  const unsigned cov_len = sizeof (cov);

  /* ---------- Build ContextFormat3 subtable ----------
   * format         (u16) = 3
   * glyphCount     (u16) = inputCount
   * lookupCount    (u16) = 1
   * coverageOffset (u16) * glyphCount   -- all point at the one Coverage
   * lookupRecord[1] : sequenceIndex(u16), lookupListIndex(u16)
   * (then the Coverage table follows)
   */
  const unsigned ctx_header = 6;
  const unsigned ctx_covoffs = 2u * inputCount;
  const unsigned ctx_lookuprec = 4u;
  const unsigned ctx_fixed = ctx_header + ctx_covoffs + ctx_lookuprec;
  const unsigned subtable_len = ctx_fixed + cov_len;

  uint8_t *subtable = (uint8_t *) malloc (subtable_len);
  if (!subtable) return nullptr;
  memset (subtable, 0, subtable_len);

  put16 (subtable + 0, 3);            /* ContextFormat3 */
  put16 (subtable + 2, inputCount);   /* glyphCount */
  put16 (subtable + 4, 1);            /* lookupCount */

  const unsigned cov_off_in_subtable = ctx_fixed; /* coverage placed after fixed part */
  for (unsigned i = 0; i < inputCount; i++)
    put16 (subtable + ctx_header + 2 * i, (uint16_t) cov_off_in_subtable);

  /* lookupRecord */
  put16 (subtable + ctx_header + ctx_covoffs + 0, seqIndex);
  put16 (subtable + ctx_header + ctx_covoffs + 2, lookupIndex);

  /* append coverage */
  memcpy (subtable + ctx_fixed, cov, cov_len);

  /* ---------- Build Lookup table (LookupType 5 = Context) ----------
   * lookupType  (u16) = 5
   * lookupFlag  (u16) = 0
   * subTableCount (u16) = 1
   * subTableOffset (u16) * 1
   * (subtable follows)
   */
  const unsigned lookup_header = 8; /* 3 fields + 1 offset */
  const unsigned lookup_len = lookup_header + subtable_len;
  uint8_t *lookup = (uint8_t *) malloc (lookup_len);
  if (!lookup) { free (subtable); return nullptr; }
  memset (lookup, 0, lookup_len);
  put16 (lookup + 0, 5);   /* Context */
  put16 (lookup + 2, 0);   /* flag */
  put16 (lookup + 4, 1);   /* subtable count */
  put16 (lookup + 6, (uint16_t) lookup_header); /* offset to subtable */
  memcpy (lookup + lookup_header, subtable, subtable_len);
  free (subtable);

  /* ---------- LookupList ----------
   * lookupCount (u16) = 1
   * lookupOffset (u16) * 1
   * (lookup follows)
   */
  const unsigned lookuplist_header = 4;
  const unsigned lookuplist_len = lookuplist_header + lookup_len;
  uint8_t *lookuplist = (uint8_t *) malloc (lookuplist_len);
  if (!lookuplist) { free (lookup); return nullptr; }
  memset (lookuplist, 0, lookuplist_len);
  put16 (lookuplist + 0, 1); /* lookupCount */
  put16 (lookuplist + 2, (uint16_t) lookuplist_header);
  memcpy (lookuplist + lookuplist_header, lookup, lookup_len);
  free (lookup);

  /* ---------- FeatureList (1 feature referencing lookup 0) ----------
   * featureCount (u16) = 1
   * featureRecord[1]: tag(4), featureOffset(u16)
   * Feature: featureParams(u16)=0, lookupIndexCount(u16)=1, lookupListIndex[1]
   */
  uint8_t feature[6];
  put16 (feature + 0, 0); /* featureParams */
  put16 (feature + 2, 1); /* lookupIndexCount */
  put16 (feature + 4, 0); /* lookupListIndex[0] */
  const unsigned featurelist_header = 2 + 6; /* count + 1 record */
  const unsigned featurelist_len = featurelist_header + sizeof (feature);
  uint8_t *featurelist = (uint8_t *) malloc (featurelist_len);
  if (!featurelist) { free (lookuplist); return nullptr; }
  memset (featurelist, 0, featurelist_len);
  put16 (featurelist + 0, 1);           /* featureCount */
  featurelist[2] = 't'; featurelist[3] = 'e'; featurelist[4] = 's'; featurelist[5] = 't';
  put16 (featurelist + 6, (uint16_t) featurelist_header); /* featureOffset */
  memcpy (featurelist + featurelist_header, feature, sizeof (feature));

  /* ---------- ScriptList (1 script, default langsys uses feature 0) ----------
   * scriptCount(u16)=1
   * scriptRecord: tag(4), scriptOffset(u16)
   * Script: defaultLangSysOffset(u16), langSysCount(u16)=0
   * LangSys: lookupOrderOffset(u16)=0, reqFeatureIndex(u16)=0xFFFF,
   *          featureIndexCount(u16)=1, featureIndex[1]=0
   */
  uint8_t langsys[8];
  put16 (langsys + 0, 0);      /* lookupOrder */
  put16 (langsys + 2, 0xFFFF); /* reqFeatureIndex */
  put16 (langsys + 4, 1);      /* featureIndexCount */
  put16 (langsys + 6, 0);      /* featureIndex[0] */

  const unsigned script_hdr = 4; /* defaultLangSys + langSysCount */
  const unsigned script_len = script_hdr + sizeof (langsys);
  const unsigned scriptlist_header = 2 + 6; /* count + 1 record */
  const unsigned scriptlist_len = scriptlist_header + script_len;
  uint8_t *scriptlist = (uint8_t *) malloc (scriptlist_len);
  if (!scriptlist) { free (featurelist); free (lookuplist); return nullptr; }
  memset (scriptlist, 0, scriptlist_len);
  put16 (scriptlist + 0, 1); /* scriptCount */
  scriptlist[2] = 'D'; scriptlist[3] = 'F'; scriptlist[4] = 'L'; scriptlist[5] = 'T';
  put16 (scriptlist + 6, (uint16_t) scriptlist_header); /* scriptOffset */
  put16 (scriptlist + scriptlist_header + 0, (uint16_t) script_hdr); /* defaultLangSys offset */
  put16 (scriptlist + scriptlist_header + 2, 0); /* langSysCount */
  memcpy (scriptlist + scriptlist_header + script_hdr, langsys, sizeof (langsys));

  /* ---------- GSUB header ----------
   * version (u32) = 0x00010000
   * scriptListOffset(u16)
   * featureListOffset(u16)
   * lookupListOffset(u16)
   */
  const unsigned gsub_header = 10;
  const unsigned scriptlist_off  = gsub_header;
  const unsigned featurelist_off = scriptlist_off + scriptlist_len;
  const unsigned lookuplist_off  = featurelist_off + featurelist_len;
  const unsigned gsub_len = lookuplist_off + lookuplist_len;

  uint8_t *gsub = (uint8_t *) malloc (gsub_len);
  if (!gsub) { free (scriptlist); free (featurelist); free (lookuplist); return nullptr; }
  memset (gsub, 0, gsub_len);
  put32 (gsub + 0, 0x00010000);
  put16 (gsub + 4, (uint16_t) scriptlist_off);
  put16 (gsub + 6, (uint16_t) featurelist_off);
  put16 (gsub + 8, (uint16_t) lookuplist_off);
  memcpy (gsub + scriptlist_off,  scriptlist,  scriptlist_len);
  memcpy (gsub + featurelist_off, featurelist, featurelist_len);
  memcpy (gsub + lookuplist_off,  lookuplist,  lookuplist_len);
  free (scriptlist); free (featurelist); free (lookuplist);

  /* ---------- A tiny maxp so num_glyphs is sane ----------
   * version(u32)=0x00005000 (0.5), numGlyphs(u16)
   */
  uint8_t maxp[6];
  put32 (maxp + 0, 0x00005000);
  put16 (maxp + 4, 10); /* numGlyphs */
  const unsigned maxp_len = sizeof (maxp);

  /* ---------- Assemble the SFNT ----------
   * sfnt header: sfntVersion(u32)=0x00010000, numTables(u16),
   *   searchRange/entrySelector/rangeShift(u16 each)
   * table records: tag(4), checksum(4), offset(4), length(4)
   */
  const unsigned num_tables = 2; /* GSUB + maxp */
  const unsigned sfnt_hdr = 12;
  const unsigned rec_size = 16;
  const unsigned dir_len = sfnt_hdr + num_tables * rec_size;

  auto pad4 = [](unsigned n){ return (n + 3u) & ~3u; };
  const unsigned gsub_pad = pad4 (gsub_len);
  const unsigned maxp_pad = pad4 (maxp_len);

  const unsigned gsub_tab_off = dir_len;
  const unsigned maxp_tab_off = gsub_tab_off + gsub_pad;
  const unsigned total = maxp_tab_off + maxp_pad;

  uint8_t *sfnt = (uint8_t *) malloc (total);
  if (!sfnt) { free (gsub); return nullptr; }
  memset (sfnt, 0, total);

  put32 (sfnt + 0, 0x00010000);
  put16 (sfnt + 4, num_tables);
  put16 (sfnt + 6, 16);  /* searchRange (approx) */
  put16 (sfnt + 8, 0);   /* entrySelector */
  put16 (sfnt + 10, 0);  /* rangeShift */

  /* table records must be sorted by tag: GSUB (0x47535542) > maxp (0x6D617870)? 
     'G'=0x47 < 'm'=0x6d, so GSUB comes first. */
  uint8_t *rec = sfnt + sfnt_hdr;
  /* GSUB */
  rec[0] = 'G'; rec[1] = 'S'; rec[2] = 'U'; rec[3] = 'B';
  put32 (rec + 4, 0);
  put32 (rec + 8, gsub_tab_off);
  put32 (rec + 12, gsub_len);
  rec += rec_size;
  /* maxp */
  rec[0] = 'm'; rec[1] = 'a'; rec[2] = 'x'; rec[3] = 'p';
  put32 (rec + 4, 0);
  put32 (rec + 8, maxp_tab_off);
  put32 (rec + 12, maxp_len);

  memcpy (sfnt + gsub_tab_off, gsub, gsub_len);
  memcpy (sfnt + maxp_tab_off, maxp, maxp_len);
  free (gsub);

  hb_blob_t *blob = hb_blob_create ((const char *) sfnt, total,
                                    HB_MEMORY_MODE_WRITABLE, sfnt, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = build_gsub_face (data, size);
  if (!blob) return 0;

  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob);

  /* -------- NEW ROUTE 1: per-lookup substitute closure --------
   * hb_ot_layout_lookup_substitute_closure is a public entry point no accepted
   * harness drives as primary. It reaches OT::closure and the context-closure
   * machinery over CoverageFormat1's intersected_coverage_glyphs directly.
   * Collect the lookups first, then run the per-lookup closure for each, with
   * a seed glyph set so the closure actually walks the Coverage arrays. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    /* seed with a few glyphs so cur_intersected_glyphs / c->glyphs are nonempty */
    hb_set_add (glyphs, 'A');
    hb_set_add (glyphs, 'B');
    hb_set_add (glyphs, 'C');
    hb_set_add (glyphs, 0);
    hb_set_add (glyphs, 1);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    while (hb_set_next (lookups, &li))
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    /* -------- NEW ROUTE 2: bulk substitute closure over same lookups -------- */
    {
      hb_set_t *glyphs2 = hb_set_create ();
      hb_set_add (glyphs2, 'A');
      hb_set_add (glyphs2, 'B');
      hb_set_add (glyphs2, 'C');
      hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs2);
      hb_set_destroy (glyphs2);
    }

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* -------- ANCHOR: subset closure path (same as reference harness) --------
   * This keeps the original bytes-to-API mapping meaningful and drives the
   * same GSUB through hb_subset's _gsub_closure_glyphs_lookups_features. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_subset_input_set_drop_hints (input, false);
      hb_subset_input_set_retain_gids (input, false);
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      hb_set_add (codepoints, 'A');
      hb_set_add (codepoints, 'B');
      hb_set_add (codepoints, 'C');

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  return 0;
}