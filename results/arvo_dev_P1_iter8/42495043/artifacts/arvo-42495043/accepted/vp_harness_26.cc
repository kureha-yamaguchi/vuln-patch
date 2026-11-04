#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* write a big-endian uint16 at absolute buffer position p */
static inline void w16 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) ((v >> 8) & 0xff);
  p[1] = (uint8_t) (v & 0xff);
}

/*
 * Build an sfnt font that contains a GSUB table whose single lookup is a
 * ChainContextSubst (LookupType 6) Format 3 subtable.  The counts, the
 * Coverage offsets, the Coverage format/rangeRecord contents, and the
 * LookupRecord sequenceIndex/lookupListIndex are spliced from the fuzz
 * bytes, deliberately left unconstrained so the fuzzer can push
 * chain_context_closure_lookup / context_closure_recurse_lookups past the
 * end of the sanitized blob.
 *
 * Returns the total size written, or 0 on failure.
 */
static size_t
build_gsub_font (uint8_t *out, size_t cap, const uint8_t *fz, size_t fzlen)
{
  if (cap < 2048) return 0;
  memset (out, 0, cap);

  /* helper to fetch a fuzz byte with wraparound (no clamp on semantics) */
  #define FB(i) (fzlen ? fz[(i) % fzlen] : 0)

  /* ---- layout of the GSUB table ----
   * GSUB header (10 bytes): version(4) scriptListOff(2) featureListOff(2) lookupListOff(2)
   * ScriptList, FeatureList, LookupList, Lookup, ChainContextFormat3, Coverages
   */

  /* We lay GSUB at a fixed offset inside the sfnt; build it in a scratch
   * region first then compute table directory. */
  uint8_t gsub[1024];
  memset (gsub, 0, sizeof (gsub));

  unsigned pos = 0;

  /* GSUB header */
  w16 (gsub + 0, 1);         /* majorVersion */
  w16 (gsub + 2, 0);         /* minorVersion */
  /* offsets filled later */
  pos = 10;

  /* ---- ScriptList ----
   * We keep it present but empty-ish; closure does not strictly require it
   * because we call hb_ot_layout_lookups_substitute_closure with our own
   * lookup index set. */
  unsigned scriptListOff = pos;
  w16 (gsub + pos, 0); pos += 2;   /* scriptCount = 0 */

  /* ---- FeatureList ---- */
  unsigned featureListOff = pos;
  w16 (gsub + pos, 0); pos += 2;   /* featureCount = 0 */

  /* ---- LookupList ---- */
  unsigned lookupListOff = pos;
  w16 (gsub + pos, 1); pos += 2;        /* lookupCount = 1 */
  unsigned lookupOffField = pos;        /* offset[0] from lookupList */
  pos += 2;

  /* ---- Lookup ---- */
  unsigned lookupOff = pos;
  w16 (gsub + lookupOffField, lookupOff - lookupListOff);
  w16 (gsub + pos, 6); pos += 2;        /* lookupType = 6 (ChainContext) */
  w16 (gsub + pos, 0); pos += 2;        /* lookupFlag */
  w16 (gsub + pos, 1); pos += 2;        /* subTableCount = 1 */
  unsigned subOffField = pos;           /* subtable offset[0] from lookup */
  pos += 2;

  /* ---- ChainContextFormat3 subtable ----
   * uint16 format (=3)
   * uint16 backtrackGlyphCount
   * Offset16 backtrackCoverage[backtrackGlyphCount]
   * uint16 inputGlyphCount
   * Offset16 inputCoverage[inputGlyphCount]
   * uint16 lookaheadGlyphCount
   * Offset16 lookaheadCoverage[lookaheadGlyphCount]
   * uint16 seqLookupCount
   * SequenceLookupRecord seqLookupRecords[seqLookupCount]  (each: u16 seqIdx, u16 lookupIdx)
   */
  unsigned subOff = pos;
  w16 (gsub + subOffField, subOff - lookupOff);

  /* fuzzer-controlled counts (small, so offsets stay in-table but the
   * Coverage tables they point at can be truncated / malformed) */
  unsigned backtrackCount = FB(0) & 0x3;   /* 0..3 */
  unsigned inputCount     = (FB(1) & 0x3) + 1; /* 1..4, must be >=1 to matter */
  unsigned lookaheadCount = FB(2) & 0x3;   /* 0..3 */
  unsigned seqLookupCount = (FB(3) & 0x3) + 1; /* 1..4 */

  w16 (gsub + pos, 3); pos += 2;           /* format = 3 */

  /* backtrack */
  w16 (gsub + pos, backtrackCount); pos += 2;
  unsigned backCovField = pos;
  pos += 2 * backtrackCount;

  /* input */
  w16 (gsub + pos, inputCount); pos += 2;
  unsigned inputCovField = pos;
  pos += 2 * inputCount;

  /* lookahead */
  w16 (gsub + pos, lookaheadCount); pos += 2;
  unsigned lookCovField = pos;
  pos += 2 * lookaheadCount;

  /* seqLookupRecords */
  w16 (gsub + pos, seqLookupCount); pos += 2;
  for (unsigned i = 0; i < seqLookupCount; i++)
  {
    /* sequenceIndex -- left to fuzzer, including values > inputCount which
     * exercises the off-by-one / input[seqIndex-1] indexing */
    unsigned seqIdx = FB(8 + i * 2);
    unsigned lkIdx  = FB(9 + i * 2) & 0x1; /* keep within lookupCount range-ish */
    w16 (gsub + pos, seqIdx); pos += 2;
    w16 (gsub + pos, lkIdx); pos += 2;
  }

  /* ---- Coverage tables ----
   * We create a small pool of Coverage tables and point every coverage
   * offset at one of them, fuzzer-selected.  Each Coverage table's
   * format and rangeRecord/glyphArray count come from fuzz bytes, so the
   * table may claim more entries than remain within the sanitized blob. */

  /* Lay down a few coverage tables at the current position. */
  unsigned covBase[4];
  unsigned covCount = 4;
  for (unsigned c = 0; c < covCount; c++)
  {
    covBase[c] = pos;
    unsigned fmt = (FB(20 + c) & 1) ? 2 : 1;   /* format 1 or 2 */
    if (fmt == 1)
    {
      /* CoverageFormat1: u16 format, u16 glyphCount, u16 glyphArray[] */
      unsigned glyphCount = (FB(24 + c) & 0x7) + 1;  /* 1..8 -- may exceed real extent later via truncation */
      w16 (gsub + pos, 1); pos += 2;
      w16 (gsub + pos, glyphCount); pos += 2;
      for (unsigned g = 0; g < glyphCount; g++)
      {
        unsigned gid = (FB(30 + c * 8 + g) & 0x7) + 1;
        w16 (gsub + pos, gid); pos += 2;
      }
    }
    else
    {
      /* CoverageFormat2: u16 format, u16 rangeCount, RangeRecord[] (first,last,startCoverageIndex) */
      unsigned rangeCount = (FB(24 + c) & 0x7) + 1;  /* 1..8 */
      w16 (gsub + pos, 2); pos += 2;
      w16 (gsub + pos, rangeCount); pos += 2;
      for (unsigned r = 0; r < rangeCount; r++)
      {
        unsigned first = (FB(40 + c * 8 + r) & 0xf) + 1;
        unsigned last  = first + (FB(50 + c * 8 + r) & 0xf);
        w16 (gsub + pos, first); pos += 2;
        w16 (gsub + pos, last); pos += 2;
        w16 (gsub + pos, 0); pos += 2;   /* startCoverageIndex */
      }
    }
    if (pos + 64 >= sizeof (gsub)) { covCount = c + 1; break; }
  }

  /* Point each coverage offset field at a fuzzer-chosen coverage table.
   * Offsets are relative to the subtable start (subOff). */
  for (unsigned i = 0; i < backtrackCount; i++)
  {
    unsigned sel = FB(60 + i) % covCount;
    w16 (gsub + backCovField + i * 2, covBase[sel] - subOff);
  }
  for (unsigned i = 0; i < inputCount; i++)
  {
    unsigned sel = FB(70 + i) % covCount;
    w16 (gsub + inputCovField + i * 2, covBase[sel] - subOff);
  }
  for (unsigned i = 0; i < lookaheadCount; i++)
  {
    unsigned sel = FB(80 + i) % covCount;
    w16 (gsub + lookCovField + i * 2, covBase[sel] - subOff);
  }

  unsigned gsubLen = pos;

  /* Fill GSUB header offsets */
  w16 (gsub + 4, scriptListOff);
  w16 (gsub + 6, featureListOff);
  w16 (gsub + 8, lookupListOff);

  /* Deliberately allow the font's recorded GSUB length to be *smaller* than
   * gsubLen in some fuzzer states, to force sanitize to truncate the blob
   * (coverage/rangeRecord past the sanitized extent).  Controlled by one
   * fuzz byte. */
  unsigned truncate = FB(100) & 0x7;   /* 0..7 bytes shaved from stored length */

  /* ---- Assemble the sfnt ----
   * We need at least a minimal set so hb_face_create accepts it and GSUB is
   * reachable.  Provide: GSUB, and a minimal maxp (for num_glyphs), head,
   * cmap can be omitted; we also add OS/2-free minimal.  Keep it lean. */

  /* Minimal maxp (version 0.5): u32 version, u16 numGlyphs */
  uint8_t maxp[6];
  w16 (maxp + 0, 0x0000);
  w16 (maxp + 2, 0x5000);     /* 0x00005000 => version 0.5 */
  w16 (maxp + 4, 0x0100);     /* numGlyphs = 256 */

  /* Table directory */
  struct { const char *tag; const uint8_t *data; unsigned len; } tables[2];
  tables[0].tag = "GSUB"; tables[0].data = gsub; tables[0].len = gsubLen > truncate ? gsubLen - truncate : gsubLen;
  tables[1].tag = "maxp"; tables[1].data = maxp; tables[1].len = sizeof (maxp);
  unsigned numTables = 2;

  unsigned o = 0;
  /* offset table */
  w16 (out + 0, 0x0001); w16 (out + 2, 0x0000);  /* sfnt version 0x00010000 */
  w16 (out + 4, numTables);
  /* searchRange / entrySelector / rangeShift -- rough but accepted */
  w16 (out + 6, 16);
  w16 (out + 8, 0);
  w16 (out + 10, numTables * 16 - 16);
  o = 12;

  unsigned dirOff = o;
  o += numTables * 16;

  /* table data region */
  unsigned dataOff = o;
  for (unsigned i = 0; i < numTables; i++)
  {
    unsigned off = dataOff;
    unsigned len = tables[i].len;
    if (off + len + 16 >= cap) return 0;
    memcpy (out + off, tables[i].data, len);

    /* directory entry */
    uint8_t *de = out + dirOff + i * 16;
    memcpy (de, tables[i].tag, 4);
    /* checksum: leave 0 (harfbuzz does not reject) */
    w16 (de + 4, 0); w16 (de + 6, 0);
    /* offset (u32) */
    de[8] = (off >> 24) & 0xff; de[9] = (off >> 16) & 0xff;
    de[10] = (off >> 8) & 0xff; de[11] = off & 0xff;
    /* length (u32) */
    de[12] = (len >> 24) & 0xff; de[13] = (len >> 16) & 0xff;
    de[14] = (len >> 8) & 0xff; de[15] = len & 0xff;

    dataOff = off + ((len + 3) & ~3u);  /* 4-byte align */
  }

  #undef FB
  return dataOff;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  /* ---- Route A (anchor): drive the raw PoC bytes through the subset path.
   * This keeps the recorded PoC a valid seed: it reaches the closure region
   * exactly as the reference harness did. We do it FIRST so the fuzzer's
   * first input (the PoC) still exercises the known path on vulnerable
   * builds, and on fixed builds execution continues to route B. ----
   *
   * NOTE: we create the face from the raw fuzz bytes (no re-encoding), the
   * same mapping the reference harness uses. */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    /* Drive the GSUB substitute-closure directly over face-collected lookups.
     * This is a public entry point the reference harness does not call in
     * isolation, and it reaches chain_context_closure_lookup for a
     * ChainContextSubst lookup without going through the subset plan's
     * done_lookups bookkeeping SEGV path. */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    /* seed with a spread of glyphs so coverage intersection has work to do */
    for (hb_codepoint_t g = 0; g < 32; g++)
      hb_set_add (glyphs, g);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* ---- Route B (new route, H2): synthesize a font whose GSUB lookup is a
   * ChainContextSubst Format3 subtable, with fuzzer-controlled counts,
   * sequenceIndex values and coverage offsets, then drive
   * hb_ot_layout_lookups_substitute_closure over it.  This pushes execution
   * into OT::chain_context_closure_lookup ->
   * context_closure_recurse_lookups -> intersected_coverage_glyphs over
   * CoverageFormat1/2 arrays that can be under-bounded. ---- */
  {
    static const size_t CAP = 1 << 16;
    uint8_t *font = (uint8_t *) malloc (CAP);
    if (font)
    {
      size_t fontLen = build_gsub_font (font, CAP, data, size);
      if (fontLen >= 32)
      {
        hb_blob_t *blob = hb_blob_create ((const char *) font, fontLen,
                                          HB_MEMORY_MODE_READONLY, nullptr, nullptr);
        hb_face_t *face = hb_face_create (blob, 0);

        hb_set_t *lookups = hb_set_create ();
        hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                      nullptr, nullptr, nullptr, lookups);

        /* If collect_lookups found nothing (e.g. script list empty), fall
         * back to explicitly requesting lookup 0, which is the one we built. */
        if (hb_set_is_empty (lookups))
          hb_set_add (lookups, 0);

        hb_set_t *glyphs = hb_set_create ();
        for (hb_codepoint_t g = 1; g < 64; g++)
          hb_set_add (glyphs, g);

        /* The driver call: closure over our ChainContextSubst lookup. */
        hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

        /* Also exercise the single-lookup public entry point for lookup 0,
         * a sibling route into the same closure dispatch. */
        hb_set_t *glyphs2 = hb_set_create ();
        for (hb_codepoint_t g = 1; g < 64; g++)
          hb_set_add (glyphs2, g);
        hb_ot_layout_lookup_substitute_closure (face, 0, glyphs2);
        hb_set_destroy (glyphs2);

        hb_set_destroy (glyphs);
        hb_set_destroy (lookups);
        hb_face_destroy (face);
        hb_blob_destroy (blob);
      }
      free (font);
    }
  }

  return 0;
}