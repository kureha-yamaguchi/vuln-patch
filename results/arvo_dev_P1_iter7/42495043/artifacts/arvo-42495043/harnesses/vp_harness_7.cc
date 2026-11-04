#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/* Big-endian helpers for building an in-memory sfnt. */
static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/*
 * H5: drive the closure machinery into a GSUB ChainContextFormat3 lookup
 * (lookup type 6, format 3) whose backtrack/input/lookahead Coverage tables
 * are truncated / malformed. The chaining variant reaches the identical
 * context_closure_recurse_lookups + Coverage::intersected_coverage_glyphs
 * helper as the plain ContextFormat3 PoC, but through
 * chain_context_closure_lookup -- a separate subtable type.
 *
 * We let the fuzzer own the coverage counts / offsets / RangeRecord & glyph
 * array entries: those are the fields whose trusted-from-font values drive the
 * out-of-bounds 2-byte read. We splice the fuzz bytes into the coverage region
 * so libFuzzer starts inside the right dialect.
 */

/* Build a minimal GSUB table with one ScriptList->Feature->Lookup chain whose
 * single lookup is type 6 format 3 (ChainContext). Coverage area is filled
 * from fuzz bytes. Returns a malloc'd buffer (caller frees) and sets *out_len. */
static uint8_t *
build_gsub (const uint8_t *fuzz, size_t fuzz_len, unsigned *out_len)
{
  /* Layout of the GSUB blob we emit:
   *   [0]  GSUB header (version 1.0 + 3 offsets)              = 10 bytes
   *   ScriptList  : 1 script 'DFLT' -> 1 langsys -> feature 0
   *   FeatureList : 1 feature 'test' -> lookup 0
   *   LookupList  : 1 lookup, type 6, 1 subtable
   *   Lookup subtable: ChainContextFormat3
   */

  /* We'll place everything in a contiguous buffer and patch offsets. */
  unsigned cap = 4096 + (unsigned) fuzz_len;
  uint8_t *b = (uint8_t *) calloc (1, cap);
  if (!b) return nullptr;

  unsigned p = 0;

  /* ---- GSUB header ---- */
  unsigned gsub_hdr = p;
  put32 (b + p, 0x00010000); p += 4;   /* version 1.0 */
  unsigned off_scriptlist_field = p; p += 2;
  unsigned off_featurelist_field = p; p += 2;
  unsigned off_lookuplist_field = p; p += 2;

  /* ---- ScriptList ---- */
  unsigned scriptlist = p;
  put16 (b + off_scriptlist_field, scriptlist - gsub_hdr);
  put16 (b + p, 1); p += 2;            /* scriptCount */
  memcpy (b + p, "DFLT", 4); p += 4;   /* scriptTag */
  unsigned script_rec_off_field = p; p += 2;

  unsigned script_table = p;
  put16 (b + script_rec_off_field, script_table - scriptlist);
  unsigned default_langsys_field = p; p += 2;
  put16 (b + p, 0); p += 2;            /* langSysCount */

  unsigned langsys = p;
  put16 (b + default_langsys_field, langsys - script_table);
  put16 (b + p, 0); p += 2;            /* lookupOrderOffset (NULL) */
  put16 (b + p, 0); p += 2;            /* requiredFeatureIndex */
  put16 (b + p, 1); p += 2;            /* featureIndexCount */
  put16 (b + p, 0); p += 2;            /* featureIndices[0] -> feature 0 */

  /* ---- FeatureList ---- */
  unsigned featurelist = p;
  put16 (b + off_featurelist_field, featurelist - gsub_hdr);
  put16 (b + p, 1); p += 2;            /* featureCount */
  memcpy (b + p, "test", 4); p += 4;   /* featureTag */
  unsigned feature_off_field = p; p += 2;

  unsigned feature_table = p;
  put16 (b + feature_off_field, feature_table - featurelist);
  put16 (b + p, 0); p += 2;            /* featureParams (NULL) */
  put16 (b + p, 1); p += 2;            /* lookupIndexCount */
  put16 (b + p, 0); p += 2;            /* lookupListIndices[0] -> lookup 0 */

  /* ---- LookupList ---- */
  unsigned lookuplist = p;
  put16 (b + off_lookuplist_field, lookuplist - gsub_hdr);
  put16 (b + p, 1); p += 2;            /* lookupCount */
  unsigned lookup_off_field = p; p += 2;

  unsigned lookup_table = p;
  put16 (b + lookup_off_field, lookup_table - lookuplist);
  put16 (b + p, 6); p += 2;            /* lookupType = 6 (ChainContext) */
  put16 (b + p, 0); p += 2;            /* lookupFlag */
  put16 (b + p, 1); p += 2;            /* subTableCount */
  unsigned subtable_off_field = p; p += 2;

  /* ---- ChainContextFormat3 subtable ----
   * struct:
   *   uint16 format = 3
   *   uint16 backtrackGlyphCount
   *   Offset16 backtrackCoverageOffsets[backtrackGlyphCount]
   *   uint16 inputGlyphCount
   *   Offset16 inputCoverageOffsets[inputGlyphCount]
   *   uint16 lookaheadGlyphCount
   *   Offset16 lookaheadCoverageOffsets[lookaheadGlyphCount]
   *   uint16 seqLookupCount
   *   SequenceLookupRecord seqLookupRecords[seqLookupCount]
   *
   * The counts / coverage offsets / referenced Coverage tables are the
   * controlling fields -- we carve them from fuzz bytes so the fuzzer can
   * drive them off the end of the sanitized blob.
   */
  unsigned subtable = p;
  put16 (b + subtable_off_field, subtable - lookup_table);

  /* Carve a few controlling counts from the fuzz bytes. Keep them small so
   * the structure stays parseable but let the fuzzer vary them. */
  unsigned bt_count   = fuzz_len > 0 ? (fuzz[0] & 0x03) : 0;   /* backtrack */
  unsigned in_count   = fuzz_len > 1 ? (1 + (fuzz[1] & 0x03)) : 1; /* input >=1 */
  unsigned la_count   = fuzz_len > 2 ? (fuzz[2] & 0x03) : 0;   /* lookahead */

  put16 (b + p, 3); p += 2;            /* format = 3 */

  put16 (b + p, bt_count); p += 2;     /* backtrackGlyphCount */
  unsigned bt_off_fields = p;
  p += 2 * bt_count;

  put16 (b + p, in_count); p += 2;     /* inputGlyphCount */
  unsigned in_off_fields = p;
  p += 2 * in_count;

  put16 (b + p, la_count); p += 2;     /* lookaheadGlyphCount */
  unsigned la_off_fields = p;
  p += 2 * la_count;

  /* seqLookupCount + one record pointing back at lookup 0, seqIndex from fuzz.
   * seqIndex is deliberately given the full range (no clamp) so the off-by-one
   * input[seqIndex-1] path can also be exercised. */
  put16 (b + p, 1); p += 2;            /* seqLookupCount */
  unsigned seq_index = fuzz_len > 3 ? fuzz[3] : 0;
  put16 (b + p, seq_index); p += 2;    /* sequenceIndex (uncapped) */
  put16 (b + p, 0); p += 2;            /* lookupListIndex -> lookup 0 (recurse) */

  /* ---- Coverage tables ----
   * Emit one Coverage table per coverage offset. We alternate Format1 and
   * Format2 and splice fuzz bytes into the glyph/RangeRecord arrays, letting
   * their counts run from the fuzz input so the array walk can overrun. */
  const uint8_t *fp = fuzz;
  size_t frem = fuzz_len;
  unsigned fpos = 4; /* bytes already consumed for the counts above */

  auto take = [&](unsigned n) -> unsigned {
    unsigned v = 0;
    for (unsigned i = 0; i < n; i++) {
      v = (v << 8) | (fpos < frem ? fp[fpos] : 0);
      fpos++;
    }
    return v;
  };

  auto emit_coverage = [&](unsigned off_field_base, unsigned idx) {
    unsigned cov = p;
    put16 (b + off_field_base + 2 * idx, cov - subtable);

    unsigned fmt = (take (1) & 1) ? 2 : 1;
    if (p + 4 >= cap) { put16 (b + off_field_base + 2 * idx, 0); return; }

    if (fmt == 1) {
      /* CoverageFormat1: format, glyphCount, glyphArray[glyphCount]
       * glyphCount is carved from fuzz and NOT clamped to what we emit,
       * so the array read can overrun the blob (H1/H5 shared root cause). */
      unsigned gcount = take (1); /* 0..255, trusted from font */
      put16 (b + p, 1); p += 2;
      put16 (b + p, gcount); p += 2;
      /* Emit only a few real entries; the trusted count exceeds them. */
      unsigned emit_n = gcount;
      if (emit_n > 4) emit_n = 4;       /* truncate the physical array */
      for (unsigned i = 0; i < emit_n && p + 2 <= cap; i++) {
        put16 (b + p, take (2) & 0xFFFF); p += 2;
      }
    } else {
      /* CoverageFormat2: format, rangeCount, RangeRecord[rangeCount]
       * where RangeRecord = {first, last, startCoverageIndex}.
       * rangeCount trusted; emit fewer physical records than claimed. */
      unsigned rcount = take (1);
      put16 (b + p, 2); p += 2;
      put16 (b + p, rcount); p += 2;
      unsigned emit_n = rcount;
      if (emit_n > 4) emit_n = 4;
      for (unsigned i = 0; i < emit_n && p + 6 <= cap; i++) {
        put16 (b + p, take (2) & 0xFFFF); p += 2;  /* first */
        put16 (b + p, take (2) & 0xFFFF); p += 2;  /* last  */
        put16 (b + p, i); p += 2;                  /* startCoverageIndex */
      }
    }
  };

  for (unsigned i = 0; i < bt_count && p + 8 < cap; i++) emit_coverage (bt_off_fields, i);
  for (unsigned i = 0; i < in_count && p + 8 < cap; i++) emit_coverage (in_off_fields, i);
  for (unsigned i = 0; i < la_count && p + 8 < cap; i++) emit_coverage (la_off_fields, i);

  *out_len = p;
  return b;
}

/* Build an sfnt wrapper with just a GSUB table. */
static hb_blob_t *
build_face_blob (const uint8_t *fuzz, size_t fuzz_len)
{
  unsigned gsub_len = 0;
  uint8_t *gsub = build_gsub (fuzz, fuzz_len, &gsub_len);
  if (!gsub) return nullptr;

  /* sfnt header (1 table) + table record + GSUB table (4-byte aligned). */
  unsigned num_tables = 1;
  unsigned sfnt_hdr = 12;
  unsigned rec = 16;
  unsigned data_off = sfnt_hdr + rec * num_tables;
  unsigned gsub_pad = (gsub_len + 3) & ~3u;

  unsigned total = data_off + gsub_pad;
  uint8_t *f = (uint8_t *) calloc (1, total);
  if (!f) { free (gsub); return nullptr; }

  put32 (f + 0, 0x00010000);     /* sfnt version */
  put16 (f + 4, num_tables);     /* numTables */
  put16 (f + 6, 16);             /* searchRange */
  put16 (f + 8, 0);              /* entrySelector */
  put16 (f + 10, 0);             /* rangeShift */

  unsigned r = sfnt_hdr;
  memcpy (f + r, "GSUB", 4);
  put32 (f + r + 4, 0);          /* checksum */
  put32 (f + r + 8, data_off);   /* offset */
  put32 (f + r + 12, gsub_len);  /* length */

  memcpy (f + data_off, gsub, gsub_len);
  free (gsub);

  return hb_blob_create ((const char *) f, total, HB_MEMORY_MODE_WRITABLE,
                         f, free);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* Build the ChainContextFormat3 variant container from the fuzz bytes. */
  hb_blob_t *blob = build_face_blob (data, size);
  if (!blob) return 0;

  hb_face_t *face = hb_face_create (blob, 0);

  /* New route: run hb_subset with GSUB/GPOS/GDEF layout RETAINED, which drives
   * _populate_gids_to_retain -> _gsub_closure_glyphs_lookups_features ->
   * hb_ot_layout_lookups_substitute_closure -> the chain context closure
   * machinery over our malformed Coverage tables. */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* Keep layout tables so the closure path runs. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

    /* Seed some glyphs into the retain set so closure actually iterates. */
    hb_set_t *gids = hb_subset_input_glyph_set (input);
    for (hb_codepoint_t g = 0; g < 64; g++)
      hb_set_add (gids, g);

    /* Seed some unicodes too, to exercise the cmap closure branch harmlessly. */
    hb_set_t *unis = hb_subset_input_unicode_set (input);
    for (hb_codepoint_t c = 'A'; c <= 'Z'; c++)
      hb_set_add (unis, c);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);
    hb_subset_input_destroy (input);
  }

  /* Secondary route into the same closure helper via the layout API directly,
   * which is a different caller chain (hb_ot_layout_lookups_substitute_closure
   * through collected lookups) over the same malformed ChainContext tables. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_TAG ('G', 'S', 'U', 'B'),
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 64; g++)
      hb_set_add (glyphs, g);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}