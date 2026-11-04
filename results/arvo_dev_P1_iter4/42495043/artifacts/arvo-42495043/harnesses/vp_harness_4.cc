#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* Helpers to emit big-endian fields into a growable buffer. */
static void put16 (unsigned char *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (unsigned char *p, unsigned v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/*
 * Build a minimal sfnt with a GSUB table carrying a single Lookup of type 5
 * (Context), subformat 3 (ContextFormat3).  The fields that drive
 * context_closure_recurse_lookups -- glyphCount (inputCount), lookupCount,
 * and each LookupRecord's sequenceIndex/lookupListIndex -- are carved from the
 * fuzz bytes and left UNCLAMPED so the fuzzer can make seqIndex index near/past
 * the lookupRecord array and feed an out-of-range value into
 * intersected_glyphs_func -> RangeRecord::intersects.
 *
 * Coverage offsets point at a CoverageFormat2 whose RangeRecord count is also
 * fuzz-controlled, so a truncated/overlong range array reads past the blob.
 */
static hb_blob_t *
build_gsub_context3 (const uint8_t *data, size_t size)
{
  if (size < 16) return nullptr;

  /* Carve controlling fields from the head of the fuzz input. */
  unsigned glyphCount  = (unsigned) ((data[0] << 8) | data[1]);   /* inputCount  */
  unsigned lookupCount = (unsigned) ((data[2] << 8) | data[3]);   /* lookupCount */
  unsigned seqIndex0   = (unsigned) ((data[4] << 8) | data[5]);
  unsigned lookupIdx0  = (unsigned) ((data[6] << 8) | data[7]);
  unsigned rangeCount  = (unsigned) ((data[8] << 8) | data[9]);   /* CoverageFormat2 len */
  unsigned seqIndex1   = (unsigned) ((data[10] << 8) | data[11]);

  /* Keep the allocated array sizes small & finite so we actually write a short
   * buffer while the on-blob counts can be huge -> past-end reads. */
  unsigned emit_glyphs  = glyphCount  & 0x3;      /* number of coverage offsets we actually store */
  unsigned emit_lookups = lookupCount & 0x3;      /* number of LookupRecords we actually store     */
  unsigned emit_ranges  = rangeCount  & 0x3;      /* RangeRecords we actually store                */

  /* ----- Build GSUB ----- */
  /* Layout:
   *   GSUB header (10 bytes): version(4) ScriptList(2) FeatureList(2) LookupList(2)
   *   ScriptList, FeatureList point at empty tables.
   *   LookupList -> Lookup -> ContextFormat3 -> coverages -> CoverageFormat2
   */
  unsigned char buf[4096];
  memset (buf, 0, sizeof (buf));
  unsigned off = 0;

  /* GSUB header */
  unsigned gsub_base = 0;
  put32 (buf + off, 0x00010000); off += 4;       /* version 1.0 */
  unsigned scriptlist_off_pos  = off; off += 2;
  unsigned featurelist_off_pos = off; off += 2;
  unsigned lookuplist_off_pos  = off; off += 2;

  /* Empty ScriptList (count=0) */
  put16 (buf + scriptlist_off_pos, off - gsub_base);
  put16 (buf + off, 0); off += 2;

  /* Empty FeatureList (count=0) */
  put16 (buf + featurelist_off_pos, off - gsub_base);
  put16 (buf + off, 0); off += 2;

  /* LookupList */
  unsigned lookuplist_base = off;
  put16 (buf + lookuplist_off_pos, lookuplist_base - gsub_base);
  put16 (buf + off, 1); off += 2;                /* lookupCount = 1 */
  unsigned lookup_off_pos = off; off += 2;       /* offset to Lookup */

  /* Lookup */
  unsigned lookup_base = off;
  put16 (buf + lookup_off_pos, lookup_base - lookuplist_base);
  put16 (buf + off, 5); off += 2;                /* lookupType = Context */
  put16 (buf + off, 0); off += 2;                /* lookupFlag */
  put16 (buf + off, 1); off += 2;                /* subTableCount = 1 */
  unsigned subtable_off_pos = off; off += 2;     /* offset to subtable */

  /* ContextFormat3 subtable */
  unsigned ctx_base = off;
  put16 (buf + subtable_off_pos, ctx_base - lookup_base);
  put16 (buf + off, 3); off += 2;                /* format = 3 */
  /* glyphCount (inputCount) -- UNCLAMPED on blob */
  put16 (buf + off, glyphCount); off += 2;
  /* lookupCount -- UNCLAMPED on blob */
  put16 (buf + off, lookupCount); off += 2;

  /* coverageOffsets[emit_glyphs] : Offset16 each, relative to subtable start.
   * We only actually store emit_glyphs of them; if glyphCount > emit_glyphs the
   * reader walks past this array (sibling: trusted glyphCount). */
  unsigned cov_off_pos[4];
  for (unsigned i = 0; i < emit_glyphs; i++) { cov_off_pos[i] = off; off += 2; }

  /* lookupRecords[emit_lookups] : each is {sequenceIndex(2), lookupListIndex(2)}.
   * Only emit_lookups stored; lookupCount on blob may exceed this -> the loop in
   * context_closure_recurse_lookups walks lookupRecord[i] past the stored array. */
  for (unsigned i = 0; i < emit_lookups; i++)
  {
    unsigned si = (i == 0) ? seqIndex0 : seqIndex1;
    unsigned li = (i == 0) ? lookupIdx0 : (lookupIdx0 ^ (i * 0x101));
    put16 (buf + off, si); off += 2;             /* sequenceIndex -- UNCLAMPED */
    put16 (buf + off, li); off += 2;             /* lookupListIndex -- UNCLAMPED */
  }

  /* CoverageFormat2 table referenced by every coverage offset. */
  unsigned cov2_base = off;
  for (unsigned i = 0; i < emit_glyphs; i++)
    put16 (buf + cov_off_pos[i], cov2_base - ctx_base);

  put16 (buf + off, 2); off += 2;                /* coverageFormat = 2 */
  /* rangeCount -- UNCLAMPED on blob; triggers RangeRecord::intersects over-read */
  put16 (buf + off, rangeCount); off += 2;
  for (unsigned i = 0; i < emit_ranges; i++)
  {
    /* RangeRecord: startGlyphID(2) endGlyphID(2) startCoverageIndex(2) */
    unsigned base = 12 + i;
    put16 (buf + off, base);        off += 2;     /* first */
    put16 (buf + off, base + 3);    off += 2;     /* last  */
    put16 (buf + off, 0);           off += 2;     /* startCoverageIndex */
  }
  /* Deliberately do NOT pad for the unstored (rangeCount - emit_ranges) records:
     those will be read past the GSUB blob end. */

  unsigned gsub_len = off;

  /* ----- Build sfnt wrapping GSUB + a tiny maxp/head so face is usable ----- */
  /* We also want a cmap? Not needed for the lookup-closure route; subset/closure
     use glyph set directly.  Provide GSUB + head + maxp. */
  const unsigned num_tables = 3;
  unsigned sfnt_hdr = 12;
  unsigned dir = sfnt_hdr + num_tables * 16;

  /* head table (54 bytes typical; a short stub is tolerated by face creation path
     since we only drive layout closure). Provide minimal 54-byte head. */
  unsigned char head[54];
  memset (head, 0, sizeof (head));
  put32 (head + 0, 0x00010000);                  /* version */
  put16 (head + 18, 1000);                        /* unitsPerEm */
  put16 (head + 50, 0);                           /* indexToLocFormat */

  /* maxp (version 0.5 = 6 bytes) with numGlyphs */
  unsigned char maxp[6];
  memset (maxp, 0, sizeof (maxp));
  put32 (maxp + 0, 0x00005000);                  /* 0.5 */
  put16 (maxp + 4, 64);                           /* numGlyphs */

  /* Assemble */
  static unsigned char out[8192];
  unsigned p = 0;
  memset (out, 0, sizeof (out));

  put32 (out + 0, 0x00010000);                    /* sfnt version */
  put16 (out + 4, num_tables);
  put16 (out + 6, 0); put16 (out + 8, 0); put16 (out + 10, 0);
  p = dir;

  struct { const char *tag; const unsigned char *d; unsigned len; } tbls[3] = {
    { "GSUB", buf,  gsub_len },
    { "head", head, (unsigned) sizeof (head) },
    { "maxp", maxp, (unsigned) sizeof (maxp) },
  };

  for (unsigned i = 0; i < num_tables; i++)
  {
    unsigned tlen = tbls[i].len;
    if (p + tlen > sizeof (out)) return nullptr;
    unsigned rec = sfnt_hdr + i * 16;
    memcpy (out + rec, tbls[i].tag, 4);
    put32 (out + rec + 4, 0);                      /* checksum */
    put32 (out + rec + 8, p);                      /* offset */
    put32 (out + rec + 12, tlen);                  /* length */
    memcpy (out + p, tbls[i].d, tlen);
    p += (tlen + 3) & ~3u;                         /* 4-byte align */
    if (p > sizeof (out)) return nullptr;
  }

  return hb_blob_create ((const char *) out, p, HB_MEMORY_MODE_DUPLICATE, nullptr, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---- ANCHOR: feed the raw bytes to the face exactly like the reference
     harness, so the recorded PoC remains a valid seed and reaches the
     ContextFormat3 closure path through the subset driver. ---- */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    /* NEW ROUTE: collect GSUB lookups then drive the per-lookup substitute
       closure directly -- a public entry point no accepted harness calls in
       combination with hb_ot_layout_collect_lookups, reaching
       context_closure_recurse_lookups from a different caller than hb_subset. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 1; g <= 40; g++)
      hb_set_add (glyphs, g);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &li) && guard++ < 64)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* ---- EXPLORE: build an in-harness GSUB ContextFormat3 container whose
     glyphCount / lookupCount / sequenceIndex / CoverageFormat2 rangeCount are
     spliced straight from the fuzz bytes (unclamped).  Drive the same closure
     machinery through it so the fuzzer starts inside the right dialect. ---- */
  hb_blob_t *cblob = build_gsub_context3 (data, size);
  if (cblob)
  {
    hb_face_t *cface = hb_face_create (cblob, 0);

    /* Route A: collect + per-lookup closure on the crafted GSUB. */
    hb_set_t *lks = hb_set_create ();
    hb_ot_layout_collect_lookups (cface, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lks);
    hb_set_t *gl = hb_set_create ();
    for (hb_codepoint_t g = 1; g <= 40; g++)
      hb_set_add (gl, g);

    hb_codepoint_t li = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lks, &li) && guard++ < 64)
      hb_ot_layout_lookup_substitute_closure (cface, li, gl);

    /* Route B: whole-GSUB substitute closure (different caller into the same
       context_closure_recurse_lookups). */
    hb_ot_layout_lookups_substitute_closure (cface, lks, gl);

    hb_set_destroy (gl);
    hb_set_destroy (lks);

    /* Route C: the subset driver (anchor's own path) over the crafted font. */
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_t *cps = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t c = 'A'; c <= 'Z'; c++)
        hb_set_add (cps, c);
      hb_face_t *res = hb_subset (cface, input);
      hb_face_destroy (res);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (cface);
    hb_blob_destroy (cblob);
  }

  return 0;
}