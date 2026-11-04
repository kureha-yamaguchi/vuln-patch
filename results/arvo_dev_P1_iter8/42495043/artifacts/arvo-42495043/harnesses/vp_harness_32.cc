#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H4: OT::intersected_coverage_glyphs with a CoverageFormat1 (glyph array)
 * Coverage that is under-bounded relative to the sanitized table extent.
 *
 * Route taken: build a GSUB font in-memory whose context lookup references a
 * CoverageFormat1 table (coverageFormat=1) with a glyphCount that exceeds the
 * table's real extent. Drive it through the GSUB substitution-closure public
 * API (hb_ot_layout_lookups_substitute_closure / hb_ot_layout_collect_lookups)
 * -- a route NOT taken through the generic hb_subset path alone -- and also
 * through hb_subset so the fuzzer gets both entry points.
 *
 * The anchor PoC bytes are still passed straight to hb_blob_create / hb_face_create
 * the same way the reference harness does, so the recorded PoC remains a valid seed.
 */

static void
be16 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) (v >> 8);
  p[1] = (uint8_t) (v & 0xff);
}

/* Build a minimal single-table sfnt wrapping a GSUB blob. */
static hb_blob_t *
build_gsub_face_blob (const uint8_t *gsub, unsigned gsub_len)
{
  const unsigned num_tables = 1;
  const unsigned sfnt_header = 12;
  const unsigned dir_entry = 16;
  unsigned gsub_off = sfnt_header + num_tables * dir_entry;
  /* pad gsub to 4 */
  unsigned gsub_pad = (gsub_len + 3u) & ~3u;
  unsigned total = gsub_off + gsub_pad;

  uint8_t *buf = (uint8_t *) calloc (1, total ? total : 1);
  if (!buf) return nullptr;

  /* sfnt header */
  be16 (buf + 0, 0x0001); be16 (buf + 2, 0x0000); /* version 1.0 */
  be16 (buf + 4, num_tables);
  be16 (buf + 6, 0); /* searchRange */
  be16 (buf + 8, 0); /* entrySelector */
  be16 (buf + 10, 0); /* rangeShift */

  /* table directory entry for GSUB */
  uint8_t *de = buf + sfnt_header;
  de[0] = 'G'; de[1] = 'S'; de[2] = 'U'; de[3] = 'B';
  be16 (de + 4, 0); be16 (de + 6, 0); /* checksum */
  be16 (de + 8, gsub_off >> 16); be16 (de + 10, gsub_off & 0xffff); /* offset */
  be16 (de + 12, gsub_len >> 16); be16 (de + 14, gsub_len & 0xffff); /* length */

  memcpy (buf + gsub_off, gsub, gsub_len);

  hb_blob_t *blob = hb_blob_create ((const char *) buf, total,
                                    HB_MEMORY_MODE_WRITABLE, buf, free);
  return blob;
}

/*
 * Construct a GSUB blob containing a ContextFormat3 lookup whose input Coverage
 * is a CoverageFormat1 with an inflated glyphCount (OOB glyph array).
 * Fields controlled by the fuzzer: glyphCount of the CoverageFormat1 table,
 * sequenceIndex, lookupListIndex.
 */
static hb_blob_t *
build_crafted_gsub (const uint8_t *data, size_t size)
{
  /* carve controlling fields */
  unsigned glyph_count = 0xffff;
  unsigned seq_index = 0;
  unsigned lookup_list_index = 0;
  if (size >= 2) glyph_count = (data[0] << 8) | data[1];
  if (size >= 4) seq_index = (data[2] << 8) | data[3];
  if (size >= 6) lookup_list_index = (data[4] << 8) | data[5];

  uint8_t gsub[256];
  memset (gsub, 0, sizeof (gsub));
  unsigned p = 0;

  /* GSUB header 1.0 */
  be16 (gsub + 0, 0x0001); be16 (gsub + 2, 0x0000);
  be16 (gsub + 4, 10); /* ScriptList offset */
  be16 (gsub + 6, 20); /* FeatureList offset */
  be16 (gsub + 8, 30); /* LookupList offset */

  /* ScriptList @10 : 1 script "DFLT" */
  p = 10;
  be16 (gsub + p, 1);               /* scriptCount */
  gsub[p+2]='D'; gsub[p+3]='F'; gsub[p+4]='L'; gsub[p+5]='T';
  be16 (gsub + p + 6, 8);           /* script offset -> @18 */
  /* Script @18 */
  be16 (gsub + 18, 2);              /* defaultLangSys offset -> @20 (into featurelist area, loose) */

  /* FeatureList @20 : 1 feature */
  p = 20;
  be16 (gsub + p, 1);               /* featureCount */
  gsub[p+2]='t'; gsub[p+3]='e'; gsub[p+4]='s'; gsub[p+5]='t';
  be16 (gsub + p + 6, 8);           /* feature offset -> @28 */
  /* Feature @28 */
  be16 (gsub + 28, 0);              /* featureParams */
  /* lookupIndexCount stays 0 (we'll close over lookups directly) */

  /* LookupList @30 : 1 lookup */
  p = 30;
  be16 (gsub + p, 1);               /* lookupCount */
  be16 (gsub + p + 2, 6);           /* lookup offset -> @36 */

  /* Lookup @36 : LookupType 6 (Context substitution via... we use type 5 = Context) */
  p = 36;
  be16 (gsub + p, 5);               /* lookupType = Context */
  be16 (gsub + p + 2, 0);           /* lookupFlag */
  be16 (gsub + p + 4, 1);           /* subTableCount */
  be16 (gsub + p + 6, 8);           /* subtable offset -> @44 */

  /* ContextFormat3 subtable @44 */
  p = 44;
  be16 (gsub + p, 3);               /* format = 3 */
  be16 (gsub + p + 2, 1);           /* glyphCount (inputCount) = 1 */
  be16 (gsub + p + 4, 1);           /* lookupCount = 1 */
  /* coverageOffsets[1] @ p+6 */
  unsigned cov_off_field = p + 6;
  /* LookupRecord[1] right after coverage offsets */
  unsigned lr_field = p + 8;
  be16 (gsub + lr_field, seq_index & 0xffff);        /* sequenceIndex */
  be16 (gsub + lr_field + 2, lookup_list_index & 0xffff); /* lookupListIndex */

  /* Coverage table placed after the subtable, offset relative to subtable @44 */
  unsigned cov_abs = lr_field + 4;      /* absolute offset of coverage */
  unsigned cov_rel = cov_abs - p;       /* relative to subtable start */
  be16 (gsub + cov_off_field, cov_rel);

  /* CoverageFormat1 @cov_abs : inflated glyphCount, truncated glyph array */
  be16 (gsub + cov_abs, 1);                     /* coverageFormat = 1 */
  be16 (gsub + cov_abs + 2, glyph_count & 0xffff); /* glyphCount (fuzzer, OOB) */
  /* provide just one actual glyph entry, rest will read past extent */
  be16 (gsub + cov_abs + 4, 1);                 /* glyphArray[0] = 1 */

  unsigned gsub_len = cov_abs + 6;
  if (gsub_len > sizeof (gsub)) gsub_len = sizeof (gsub);

  return build_gsub_face_blob (gsub, gsub_len);
}

static void
drive_closure (hb_face_t *face)
{
  if (!face) return;

  /* Route H4: collect lookups then run substitute-closure over them. */
  hb_set_t *lookups = hb_set_create ();
  hb_set_t *glyphs = hb_set_create ();
  if (!lookups || !glyphs)
  {
    hb_set_destroy (lookups);
    hb_set_destroy (glyphs);
    return;
  }

  /* seed some glyphs so the closure has something to intersect */
  for (hb_codepoint_t g = 0; g < 8; g++)
    hb_set_add (glyphs, g);

  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr,
                                lookups);

  /* explicit per-lookup closure entry point too */
  hb_codepoint_t li = HB_SET_VALUE_INVALID;
  while (hb_set_next (lookups, &li))
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

  /* and the all-lookups variant */
  hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

  hb_set_destroy (lookups);
  hb_set_destroy (glyphs);
}

static void
drive_subset (hb_face_t *face)
{
  if (!face) return;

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
  alloc_state = size; /* see src/failing-alloc.c */

  /* --- New route: craft a GSUB font whose context lookup references a
         CoverageFormat1 with an inflated glyphCount, and drive it through the
         substitution-closure API (H4). Fields carved from the fuzz bytes. --- */
  {
    hb_blob_t *cblob = build_crafted_gsub (data, size);
    if (cblob)
    {
      hb_face_t *cface = hb_face_create (cblob, 0);
      drive_closure (cface);
      drive_subset (cface);
      hb_face_destroy (cface);
      hb_blob_destroy (cblob);
    }
  }

  /* --- Anchor: feed the raw fuzz bytes to the real font parsing path, same
         bytes-to-API mapping as the reference harness, so the recorded PoC
         remains a valid seed and the Format3 coverage route is also exercised. --- */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    drive_closure (face);
    drive_subset (face);

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  return 0;
}