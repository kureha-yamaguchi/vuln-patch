#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb.h"
#include "hb-ot.h"
#include "hb-subset.h"

/* Big-endian helpers for building a GSUB table in-harness. */
static void put16(uint8_t *&p, uint16_t v) { *p++ = v >> 8; *p++ = v & 0xff; }
static void put32(uint8_t *&p, uint32_t v) {
  *p++ = v >> 24; *p++ = (v >> 16) & 0xff; *p++ = (v >> 8) & 0xff; *p++ = v & 0xff;
}

/*
 * Build a minimal sfnt with a GSUB table containing a single lookup of type 6
 * (contextual, ContextFormat3). The ContextFormat3 subtable carries an input
 * coverage array and a LookupRecord whose sequenceIndex is taken straight from
 * the fuzz bytes -- giving the fuzzer control of the exact field (seqIndex vs
 * inputCount) that context_closure_recurse_lookups mishandles (off-by-one:
 * `if (seqIndex > inputCount) continue;` permits seqIndex == inputCount, which
 * then reads input[seqIndex-1] == input[inputCount-1] ... and more importantly
 * with seqIndex==inputCount the array dereference logic plus the Coverage
 * intersects helper reads past bounds).
 */
static hb_face_t *build_gsub_face(const uint8_t *fz, size_t fzlen)
{
  /* Carve controlling fields from fuzz bytes. */
  uint16_t inputCount  = 1;
  uint16_t seqIndex    = 1;
  uint16_t covGlyphN   = 1;
  uint16_t covFmt1Glyph = 1;
  uint16_t rangeCount  = 1;
  uint16_t rangeFirst  = 0;
  uint16_t rangeLast   = 0xFFFF;
  if (fzlen >= 1)  inputCount    = fz[0];
  if (fzlen >= 2)  seqIndex      = fz[1];
  if (fzlen >= 3)  covGlyphN     = fz[2];
  if (fzlen >= 4)  covFmt1Glyph  = (uint16_t) fz[3];
  if (fzlen >= 6)  rangeCount    = (uint16_t)((fz[4] << 8) | fz[5]);
  if (fzlen >= 8)  rangeFirst    = (uint16_t)((fz[6] << 8) | fz[7]);
  if (fzlen >= 10) rangeLast     = (uint16_t)((fz[8] << 8) | fz[9]);

  /* Clamp only container-structural sizes so we don't blow out the buffer;
     keep the semantically-interesting fields (seqIndex, rangeCount, first/last)
     unclamped for the fuzzer to explore. */
  if (inputCount > 64) inputCount = 64;
  if (covGlyphN > 64)  covGlyphN  = 64;

  static uint8_t buf[8192];
  memset(buf, 0, sizeof(buf));

  /* --- Build the GSUB table body in a scratch region first. --- */
  static uint8_t gsub[6000];
  memset(gsub, 0, sizeof(gsub));
  uint8_t *g = gsub;

  /* GSUB header */
  put32(g, 0x00010000);     /* version 1.0 */
  put16(g, 10);             /* ScriptList offset */
  put16(g, 12);             /* FeatureList offset */
  put16(g, 14);             /* LookupList offset */

  /* ScriptList (empty) at 10 */
  put16(g, 0);
  /* FeatureList (empty) at 12 */
  put16(g, 0);

  /* LookupList at 14 */
  uint8_t *lookupList = gsub + 14;
  g = lookupList;
  put16(g, 1);              /* lookupCount = 1 */
  put16(g, 4);              /* offset to Lookup[0] from LookupList */

  /* Lookup[0] at lookupList + 4 */
  uint8_t *lookup = lookupList + 4;
  g = lookup;
  put16(g, 6);              /* lookupType = 6 (contextual chaining is 6? type 5 ctx; 6 chain)
                               use 5 for plain Context; harfbuzz: GSUB type 5 = Context */
  /* Correct: GSUB type 5 = Context, type 6 = ChainContext. Use 5 for ContextFormat3. */
  lookup = lookupList + 4;
  g = lookup;
  put16(g, 5);              /* lookupType = 5 Context */
  put16(g, 0);              /* lookupFlag */
  put16(g, 1);              /* subTableCount = 1 */
  put16(g, 8);              /* offset to subtable from Lookup */

  /* Context subtable (Format 3) at lookup + 8 */
  uint8_t *sub = lookup + 8;
  g = sub;
  put16(g, 3);              /* format = 3 (ContextFormat3) */
  put16(g, inputCount);     /* glyphCount (inputCount) */
  put16(g, 1);              /* seqLookupCount = 1 (one LookupRecord) */

  /* Coverage offset array: inputCount entries, each a 2-byte offset
     relative to the start of the subtable. */
  /* We'll place all coverage tables after the LookupRecord. */
  uint8_t *covOffsets = g;
  g += 2 * inputCount;      /* reserve space for coverage offsets */

  /* LookupRecord[0]: sequenceIndex, lookupListIndex */
  put16(g, seqIndex);       /* sequenceIndex -- fuzzer controlled */
  put16(g, 0);              /* lookupListIndex = 0 (recurse to self) */

  /* Now emit coverage tables (CoverageFormat2 with rangeRecords) and point
     each coverage offset at the first one for density. */
  uint8_t *covStart = g;
  uint16_t covOff = (uint16_t)(covStart - sub);

  /* CoverageFormat2 */
  put16(g, 2);              /* coverage format 2 */
  put16(g, rangeCount);     /* rangeCount -- fuzzer controlled (may overrun) */
  /* Emit only one real RangeRecord in the buffer; rangeCount may claim more,
     which is exactly the unbounded-array condition the root cause describes. */
  put16(g, rangeFirst);     /* first */
  put16(g, rangeLast);      /* last */
  put16(g, 0);              /* startCoverageIndex / value */

  /* Point every coverage offset to covOff. */
  uint8_t *cp = covOffsets;
  for (uint16_t i = 0; i < inputCount; i++)
    put16(cp, covOff);

  size_t gsubLen = (size_t)(g - gsub);

  /* --- Wrap the GSUB table in an sfnt. --- */
  uint8_t *b = buf;
  const uint16_t numTables = 1;
  put32(b, 0x00010000);          /* sfnt version */
  put16(b, numTables);           /* numTables */
  put16(b, 16);                  /* searchRange */
  put16(b, 0);                   /* entrySelector */
  put16(b, 0);                   /* rangeShift */

  /* Table record for GSUB */
  uint32_t tableDataOffset = 12 + 16 * numTables;
  b[0] = 'G'; b[1] = 'S'; b[2] = 'U'; b[3] = 'B'; b += 4;
  put32(b, 0);                   /* checksum */
  put32(b, tableDataOffset);     /* offset */
  put32(b, (uint32_t)gsubLen);   /* length */

  /* Copy GSUB body at tableDataOffset. */
  if (tableDataOffset + gsubLen > sizeof(buf)) return nullptr;
  memcpy(buf + tableDataOffset, gsub, gsubLen);
  size_t totalLen = tableDataOffset + gsubLen;

  hb_blob_t *blob = hb_blob_create((const char *) buf, (unsigned) totalLen,
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create(blob, 0);
  hb_blob_destroy(blob);
  return face;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* ---- NEW ROUTE: single-lookup substitute closure over crafted GSUB ----
   * This drives context_closure_recurse_lookups via
   * hb_ot_layout_lookup_substitute_closure, a public entry point no accepted
   * harness uses, with the seqIndex/inputCount/rangeCount fields carved from
   * the fuzz bytes so the off-by-one and unbounded-RangeRecord assumptions
   * are hammered directly.
   */
  hb_face_t *crafted = build_gsub_face(data, size);
  if (crafted)
  {
    unsigned count = hb_ot_layout_table_get_lookup_count(crafted, HB_OT_TAG_GSUB);

    /* Drive every lookup through the single-index substitute closure. */
    for (unsigned li = 0; li <= count && li < 4; li++)
    {
      hb_set_t *glyphs = hb_set_create();
      /* Seed with some glyphs so coverage intersection has work to do. */
      hb_set_add(glyphs, 0);
      hb_set_add(glyphs, 1);
      hb_set_add(glyphs, 0xFFFF);
      hb_ot_layout_lookup_substitute_closure(crafted, li, glyphs);
      hb_set_destroy(glyphs);
    }

    /* Also run the lookups-set form (collect lookups, then closure). */
    {
      hb_set_t *lookups = hb_set_create();
      hb_ot_layout_collect_lookups(crafted, HB_OT_TAG_GSUB,
                                   nullptr, nullptr, nullptr, lookups);
      hb_set_t *glyphs = hb_set_create();
      hb_set_add(glyphs, 0);
      hb_set_add(glyphs, 1);
      hb_ot_layout_lookups_substitute_closure(crafted, lookups, glyphs);
      hb_set_destroy(glyphs);
      hb_set_destroy(lookups);
    }

    hb_face_destroy(crafted);
  }

  /* ---- ANCHOR: original PoC mapping, so the seed still reaches the
   * subset closure path exactly as the reference harness does. ---- */
  hb_blob_t *blob = hb_blob_create((const char *) data, (unsigned) size,
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create(blob, 0);

  hb_subset_input_t *input = hb_subset_input_create_or_fail();
  if (input)
  {
    /* Keep layout tables so GSUB closure runs during subset. */
    hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G','S','U','B'));
    hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G','P','O','S'));
    hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G','D','E','F'));

    hb_set_t *codepoints = hb_subset_input_unicode_set(input);
    hb_set_add(codepoints, 'A');
    hb_set_add(codepoints, 'B');
    hb_set_add(codepoints, 'C');

    hb_face_t *result = hb_subset(face, input);
    hb_face_destroy(result);
    hb_subset_input_destroy(input);
  }

  hb_face_destroy(face);
  hb_blob_destroy(blob);

  return 0;
}