#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb.h"
#include "hb-ot.h"

/* Big-endian helpers for building the synthetic sfnt. */
static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/*
 * Build a minimal sfnt containing a single GSUB table whose only lookup is
 * type 6 (ChainContext) format 3, referencing a CoverageFormat2 in its input
 * coverage array.  The CoverageFormat2 rangeRecord count and the RangeRecord
 * first/last fields are carved directly from the fuzz bytes and NOT clamped,
 * so a truncated/overlong RangeRecord array drives the RangeRecord::intersects
 * out-of-bounds read along the chain-context closure path (H5).
 */
static hb_blob_t *
build_font (const uint8_t *data, size_t size)
{
  /* Carve controlling fields from the front of the input. */
  unsigned rangeCount = 1;
  unsigned r_first = 1, r_last = 5, r_start = 0;
  unsigned backtrackCount = 0, lookaheadCount = 0, lookupCount = 1;
  unsigned seqIndex = 0, lookupListIndex = 0;

  if (size >= 1)  rangeCount      = data[0];                 /* 0..255, unclamped-ish */
  if (size >= 3)  r_first         = (data[1] << 8) | data[2];
  if (size >= 5)  r_last          = (data[3] << 8) | data[4];
  if (size >= 7)  r_start         = (data[5] << 8) | data[6];
  if (size >= 8)  backtrackCount  = data[7] & 0x3;
  if (size >= 9)  lookaheadCount  = data[8] & 0x3;
  if (size >= 10) lookupCount     = (data[9] & 0x3) + 1;
  if (size >= 12) seqIndex        = (data[10] << 8) | data[11];
  if (size >= 14) lookupListIndex = (data[12] << 8) | data[13];

  /* ---- CoverageFormat2 table ---- */
  /* format(2) + rangeCount + rangeCount * (first,last,startCoverageIndex) */
  unsigned cov_size = 2 + 2 + rangeCount * 6;
  /* Keep the *stored* array modest so the allocation is small and the
     out-of-bounds read happens past the heap buffer; but let rangeCount in
     the header be large/attacker-controlled. We physically emit only up to a
     few records, so a large declared rangeCount reads past the table. */
  unsigned phys_records = rangeCount;
  if (phys_records > 4) phys_records = 4; /* truncate physical storage */
  unsigned cov_phys_size = 2 + 2 + phys_records * 6;

  /* ---- ChainContextFormat3 subtable ----
     format(2)
     backtrackCount(2) backtrack coverage offsets[backtrackCount](2 each)
     inputCount(2)     input coverage offsets[inputCount](2 each)   -> inputCount=1 -> our cov
     lookaheadCount(2) lookahead coverage offsets[lookaheadCount](2 each)
     lookupCount(2)    lookupRecord[lookupCount] (seqIndex(2), lookupListIndex(2)) */
  unsigned inputCount = 1;
  unsigned sub_hdr =
      2 +
      2 + backtrackCount * 2 +
      2 + inputCount * 2 +
      2 + lookaheadCount * 2 +
      2 + lookupCount * 4;

  /* The coverage table is appended after the subtable header, offset is
     relative to the start of the subtable. */
  unsigned cov_offset_in_sub = sub_hdr;
  unsigned subtable_size = sub_hdr + cov_phys_size;

  /* ---- Lookup table (one lookup) ----
     lookupType(2)=6 lookupFlag(2) subTableCount(2)=1 subtableOffset(2) */
  unsigned lookup_hdr = 2 + 2 + 2 + 1 * 2;
  unsigned lookup_size = lookup_hdr + subtable_size;

  /* ---- LookupList ----  lookupCount(2)=1 + offset(2) */
  unsigned lookuplist_size = 2 + 2 + lookup_size;

  /* ---- FeatureList ---- featureCount(2)=0 */
  unsigned featurelist_size = 2;

  /* ---- ScriptList ---- scriptCount(2)=0 */
  unsigned scriptlist_size = 2;

  /* ---- GSUB header ----
     version(4)=0x00010000 scriptListOffset(2) featureListOffset(2) lookupListOffset(2) */
  unsigned gsub_hdr = 4 + 2 + 2 + 2;

  unsigned scriptlist_off = gsub_hdr;
  unsigned featurelist_off = scriptlist_off + scriptlist_size;
  unsigned lookuplist_off = featurelist_off + featurelist_size;
  unsigned gsub_size = lookuplist_off + lookuplist_size;

  uint8_t *gsub = (uint8_t *) calloc (1, gsub_size);
  if (!gsub) return nullptr;

  put32 (gsub + 0, 0x00010000);
  put16 (gsub + 4, scriptlist_off);
  put16 (gsub + 6, featurelist_off);
  put16 (gsub + 8, lookuplist_off);

  /* ScriptList: count 0 */
  put16 (gsub + scriptlist_off, 0);
  /* FeatureList: count 0 */
  put16 (gsub + featurelist_off, 0);

  /* LookupList */
  uint8_t *ll = gsub + lookuplist_off;
  put16 (ll + 0, 1);                 /* lookupCount */
  put16 (ll + 2, 4);                 /* offset to lookup, relative to lookuplist */
  uint8_t *lk = ll + 4;
  put16 (lk + 0, 6);                 /* lookupType = ChainContext */
  put16 (lk + 2, 0);                 /* lookupFlag */
  put16 (lk + 4, 1);                 /* subTableCount */
  put16 (lk + 6, lookup_hdr);        /* subtable offset, relative to lookup */

  uint8_t *st = lk + lookup_hdr;     /* subtable start */
  uint8_t *p = st;
  put16 (p, 3); p += 2;              /* format 3 */
  put16 (p, backtrackCount); p += 2;
  for (unsigned i = 0; i < backtrackCount; i++) { put16 (p, cov_offset_in_sub); p += 2; }
  put16 (p, inputCount); p += 2;
  put16 (p, cov_offset_in_sub); p += 2;      /* input[0] -> our CoverageFormat2 */
  put16 (p, lookaheadCount); p += 2;
  for (unsigned i = 0; i < lookaheadCount; i++) { put16 (p, cov_offset_in_sub); p += 2; }
  put16 (p, lookupCount); p += 2;
  for (unsigned i = 0; i < lookupCount; i++) {
    put16 (p, seqIndex & 0xffff); p += 2;
    put16 (p, lookupListIndex & 0xffff); p += 2;
  }

  /* CoverageFormat2 at st + cov_offset_in_sub */
  uint8_t *cov = st + cov_offset_in_sub;
  put16 (cov + 0, 2);                /* coverage format 2 */
  put16 (cov + 2, rangeCount);       /* declared range count (attacker-controlled) */
  uint8_t *rr = cov + 4;
  for (unsigned i = 0; i < phys_records; i++) {
    put16 (rr + 0, (r_first + i) & 0xffff);
    put16 (rr + 2, (r_last  + i) & 0xffff);
    put16 (rr + 4, (r_start + i) & 0xffff);
    rr += 6;
  }

  /* ---- Wrap GSUB into an sfnt with a minimal maxp/head so the face is usable. */
  /* Tables: GSUB, head, maxp. */
  struct { const char tag[4]; const uint8_t *buf; unsigned len; } tables[3];
  uint8_t head[54]; memset (head, 0, sizeof head);
  put32 (head + 0, 0x00010000);     /* version */
  put16 (head + 18, 1000);          /* unitsPerEm */
  put16 (head + 50, 0);             /* indexToLocFormat */
  uint8_t maxp[6]; memset (maxp, 0, sizeof maxp);
  put32 (maxp + 0, 0x00005000);     /* version 0.5 */
  put16 (maxp + 4, 16);             /* numGlyphs */

  tables[0].buf = (const uint8_t *) "\0"; /* placeholder, filled below */
  /* assign tags */
  const char *tag0 = "GSUB", *tag1 = "head", *tag2 = "maxp";
  const uint8_t *bufs[3] = { gsub, head, maxp };
  unsigned lens[3] = { gsub_size, (unsigned) sizeof head, (unsigned) sizeof maxp };
  const char *tags[3] = { tag0, tag1, tag2 };

  unsigned numTables = 3;
  unsigned sfnt_hdr = 12 + numTables * 16;
  unsigned total = sfnt_hdr;
  unsigned offs[3];
  for (unsigned i = 0; i < numTables; i++) {
    offs[i] = total;
    total += (lens[i] + 3) & ~3u;
  }

  uint8_t *sfnt = (uint8_t *) calloc (1, total);
  if (!sfnt) { free (gsub); return nullptr; }

  put32 (sfnt + 0, 0x00010000);     /* sfnt version */
  put16 (sfnt + 4, numTables);
  put16 (sfnt + 6, 0);              /* searchRange */
  put16 (sfnt + 8, 0);              /* entrySelector */
  put16 (sfnt + 10, 0);             /* rangeShift */

  for (unsigned i = 0; i < numTables; i++) {
    uint8_t *dir = sfnt + 12 + i * 16;
    memcpy (dir, tags[i], 4);
    put32 (dir + 4, 0);             /* checksum */
    put32 (dir + 8, offs[i]);
    put32 (dir + 12, lens[i]);
    memcpy (sfnt + offs[i], bufs[i], lens[i]);
  }

  free (gsub);

  hb_blob_t *blob = hb_blob_create ((const char *) sfnt, total,
                                    HB_MEMORY_MODE_WRITABLE, sfnt, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 2) return 0;

  hb_blob_t *blob = build_font (data, size);
  if (!blob) return 0;

  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- Route A (new): shaping-closure public entry point.
     hb_ot_shape_glyphs_closure drives hb_ot_layout_lookups_substitute_closure
     through the shaping path, reaching the ChainContextFormat3::closure ->
     chain_context_closure_lookup -> context_closure_recurse_lookups ->
     intersected_coverage_glyphs -> RangeRecord::intersects chain. */
  {
    hb_font_t *font = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    /* Seed the buffer with some glyph-ish codepoints so closure has input. */
    static const hb_codepoint_t text[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
      hb_buffer_add (buffer, text[i], i);
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_guess_segment_properties (buffer);

    hb_set_t *glyphs = hb_set_create ();
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
    hb_set_destroy (glyphs);

    hb_buffer_destroy (buffer);
    hb_font_destroy (font);
  }

  /* ---- Route B: direct per-lookup substitute closure over the GSUB lookups,
     exercising ChainContextFormat3::closure through hb_ot_layout path. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    static const hb_codepoint_t seed[] = { 1, 2, 3, 4, 5 };
    for (unsigned i = 0; i < sizeof (seed) / sizeof (seed[0]); i++)
      hb_set_add (glyphs, seed[i]);

    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}