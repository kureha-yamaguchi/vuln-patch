#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: OT::closure (SingleSubst closure) via
 *   hb_ot_layout_lookups_substitute_closure -> gsub.get_lookup(i).closure()
 *
 * Route: this is a DIFFERENT entry point into the same Coverage/RangeRecord
 * machinery than the ContextFormat3 recurse path that the original PoC hit.
 * We build a GSUB table containing a SingleSubst (lookup type 1) subtable
 * whose coverage offset points to a (fuzzer-controlled, possibly truncated)
 * Coverage subtable.  We then drive hb_ot_layout_lookups_substitute_closure
 * directly (public API) with a glyph set, so OT::closure iterates
 * (this+coverage) over the Coverage table and dereferences RangeRecord /
 * glyphArray entries whose length is trusted from the file.
 *
 * We ALSO keep the anchor route (hb_subset over the raw bytes) so the recorded
 * PoC still travels through the known path.  The subset call runs first; the
 * substitute-closure call opens the new route and is driven by the same bytes
 * splice into a synthesized GSUB container.
 */

/* big-endian helpers */
static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v)
{
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/*
 * Build a minimal sfnt with a single GSUB table.
 * The GSUB contains:
 *   - ScriptList (empty)
 *   - FeatureList (empty)
 *   - LookupList with 1 lookup of type 1 (SingleSubst), 1 subtable
 *   - SingleSubstFormat1 subtable: format=1, coverageOffset, deltaGlyphID
 *   - Coverage table: fuzzer-controlled bytes (format, counts, entries)
 *
 * The coverage bytes come straight from the fuzz input so rangeCount /
 * glyphCount / first / last / glyphArray entries are all attacker-controlled.
 */
static hb_blob_t *
build_gsub_font (const uint8_t *cov, size_t cov_len, uint16_t delta)
{
  /* Layout inside GSUB:
   *   0 : header (10 bytes): version(4) scriptListOff(2) featureListOff(2) lookupListOff(2)
   *   scriptList  : count=0  (2 bytes)
   *   featureList : count=0  (2 bytes)
   *   lookupList  : count=1 (2) + offset (2)
   *   lookup      : type(2) flag(2) subTableCount(2)=1 + subtableOff(2)
   *   subtable    : SingleSubstFormat1: format(2) coverageOff(2) delta(2)
   *   coverage    : cov_len bytes (fuzzer-owned)
   */

  const unsigned headerSz   = 10;
  const unsigned scriptSz   = 2;
  const unsigned featureSz  = 2;
  const unsigned lookupListSz = 4;      /* count + 1 offset */
  const unsigned lookupSz   = 8;        /* type flag subcount + 1 offset */
  const unsigned subtableSz = 6;        /* format coverageOff delta */

  unsigned off_scriptList = headerSz;
  unsigned off_featureList = off_scriptList + scriptSz;
  unsigned off_lookupList = off_featureList + featureSz;
  unsigned off_lookup = off_lookupList + lookupListSz;
  unsigned off_subtable = off_lookup + lookupSz;
  unsigned off_coverage = off_subtable + subtableSz;

  unsigned gsub_len = off_coverage + (unsigned) cov_len;

  uint8_t *gsub = (uint8_t *) calloc (1, gsub_len ? gsub_len : 1);
  if (!gsub) return nullptr;

  /* header */
  put32 (gsub + 0, 0x00010000);                    /* version 1.0 */
  put16 (gsub + 4, off_scriptList);
  put16 (gsub + 6, off_featureList);
  put16 (gsub + 8, off_lookupList);

  /* scriptList: count = 0 */
  put16 (gsub + off_scriptList, 0);
  /* featureList: count = 0 */
  put16 (gsub + off_featureList, 0);

  /* lookupList: count=1, offset -> lookup */
  put16 (gsub + off_lookupList + 0, 1);
  put16 (gsub + off_lookupList + 2, off_lookup - off_lookupList);

  /* lookup: type=1 (SingleSubst), flag=0, subTableCount=1, offset -> subtable */
  put16 (gsub + off_lookup + 0, 1);
  put16 (gsub + off_lookup + 2, 0);
  put16 (gsub + off_lookup + 4, 1);
  put16 (gsub + off_lookup + 6, off_subtable - off_lookup);

  /* SingleSubstFormat1: format=1, coverageOffset -> coverage, deltaGlyphID */
  put16 (gsub + off_subtable + 0, 1);
  put16 (gsub + off_subtable + 2, off_coverage - off_subtable);
  put16 (gsub + off_subtable + 4, delta);

  /* coverage: fuzzer-owned bytes */
  if (cov_len)
    memcpy (gsub + off_coverage, cov, cov_len);

  /* Now build an sfnt with just this GSUB table. */
  const unsigned numTables = 1;
  const unsigned sfntHeaderSz = 12;
  const unsigned recordSz = 16;
  unsigned dataOff = sfntHeaderSz + numTables * recordSz;
  unsigned total = dataOff + gsub_len;

  uint8_t *sfnt = (uint8_t *) calloc (1, total);
  if (!sfnt) { free (gsub); return nullptr; }

  put32 (sfnt + 0, 0x00010000);     /* sfnt version */
  put16 (sfnt + 4, numTables);
  put16 (sfnt + 6, 16);             /* searchRange (approx) */
  put16 (sfnt + 8, 0);              /* entrySelector */
  put16 (sfnt + 10, 0);             /* rangeShift */

  /* table record for GSUB */
  memcpy (sfnt + 12 + 0, "GSUB", 4);
  put32 (sfnt + 12 + 4, 0);          /* checksum (ignored) */
  put32 (sfnt + 12 + 8, dataOff);    /* offset */
  put32 (sfnt + 12 + 12, gsub_len);  /* length */

  memcpy (sfnt + dataOff, gsub, gsub_len);
  free (gsub);

  hb_blob_t *blob = hb_blob_create ((const char *) sfnt, total,
				    HB_MEMORY_MODE_WRITABLE, sfnt, free);
  return blob;
}

/* Anchor route: drive the raw bytes through hb_subset like the reference. */
static void
anchor_subset (hb_face_t *face)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  /* keep layout tables so GSUB closure runs */
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
  hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
    hb_set_add (codepoints, cp);

  hb_face_t *result = hb_subset (face, input);
  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* 1) ANCHOR: run the raw PoC through hb_subset, the original route. */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);
    anchor_subset (face);
    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* 2) NEW ROUTE (H2): build a synthetic GSUB with a SingleSubst whose
   *    coverage is fuzzer-controlled, then drive
   *    hb_ot_layout_lookups_substitute_closure directly. */
  if (size >= 2)
  {
    /* carve delta from first two bytes, remainder is coverage payload */
    uint16_t delta = (uint16_t) ((data[0] << 8) | data[1]);
    const uint8_t *cov = data + 2;
    size_t cov_len = size - 2;

    hb_blob_t *blob = build_gsub_font (cov, cov_len, delta);
    if (blob)
    {
      hb_face_t *face = hb_face_create (blob, 0);

      /* glyph set to close over */
      hb_set_t *glyphs = hb_set_create ();
      /* seed with a spread of glyph ids carved from the input so the
       * coverage filter has something to intersect */
      hb_set_add (glyphs, 0);
      for (size_t i = 0; i < cov_len && i < 32; i++)
	hb_set_add (glyphs, (hb_codepoint_t) cov[i]);
      /* also some low glyph ids to hit small 'first' RangeRecord values */
      for (hb_codepoint_t g = 0; g < 8; g++)
	hb_set_add (glyphs, g);

      /* Collect lookups for GSUB and drive the substitute-closure machinery.
       * Pass NULL lookups so the code path iterates every lookup via
       * get_lookup_count() and calls closure() on each (the H2 route). */
      hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

      /* Also exercise the single-lookup public entry for lookup index 0. */
      hb_set_t *glyphs2 = hb_set_create ();
      hb_set_add (glyphs2, 0);
      for (hb_codepoint_t g = 0; g < 16; g++)
	hb_set_add (glyphs2, g);
      hb_ot_layout_lookup_substitute_closure (face, 0, glyphs2);
      hb_set_destroy (glyphs2);

      hb_set_destroy (glyphs);
      hb_face_destroy (face);
      hb_blob_destroy (blob);
    }
  }

  return 0;
}