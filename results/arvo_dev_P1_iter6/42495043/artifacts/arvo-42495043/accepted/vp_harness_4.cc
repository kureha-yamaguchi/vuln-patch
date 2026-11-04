#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* H4: OT::closure — GSUB SingleSubst lookup with malformed coverage, reached
 * via hb_ot_layout_lookup_substitute_closure (the direct caller of
 * OT::SingleSubst::closure). This opens a NEW route into OT::closure that no
 * accepted harness drives: we build a GSUB container with a SingleSubst lookup
 * referencing a truncated Coverage table, then call the per-lookup substitute
 * closure API directly, so the fuzzer explores the Coverage iteration site
 * independent of the subset-closure path.
 */

static void
append_be16 (uint8_t *&p, unsigned v)
{
  *p++ = (uint8_t) ((v >> 8) & 0xFF);
  *p++ = (uint8_t) (v & 0xFF);
}

static void
append_be32 (uint8_t *&p, unsigned v)
{
  *p++ = (uint8_t) ((v >> 24) & 0xFF);
  *p++ = (uint8_t) ((v >> 16) & 0xFF);
  *p++ = (uint8_t) ((v >> 8) & 0xFF);
  *p++ = (uint8_t) (v & 0xFF);
}

/* Build a minimal sfnt with a single GSUB table whose body is supplied. */
static hb_blob_t *
build_sfnt_with_gsub (const uint8_t *gsub_body, unsigned gsub_len)
{
  /* sfnt header (12) + 1 table record (16) + gsub body */
  unsigned total = 12 + 16 + gsub_len;
  uint8_t *buf = (uint8_t *) malloc (total);
  if (!buf) return nullptr;
  memset (buf, 0, total);

  uint8_t *p = buf;
  append_be32 (p, 0x00010000);  /* sfnt version */
  append_be16 (p, 1);           /* numTables */
  append_be16 (p, 16);          /* searchRange */
  append_be16 (p, 0);           /* entrySelector */
  append_be16 (p, 0);           /* rangeShift */

  /* table record */
  unsigned gsub_off = 12 + 16;
  *p++ = 'G'; *p++ = 'S'; *p++ = 'U'; *p++ = 'B';
  append_be32 (p, 0);           /* checksum */
  append_be32 (p, gsub_off);    /* offset */
  append_be32 (p, gsub_len);    /* length */

  memcpy (buf + gsub_off, gsub_body, gsub_len);

  hb_blob_t *blob = hb_blob_create ((const char *) buf, total,
				    HB_MEMORY_MODE_WRITABLE, buf, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* --- Route 1 (NEW): synthesized GSUB SingleSubst with malformed Coverage,
     driven through hb_ot_layout_lookup_substitute_closure. --- */
  if (size >= 8)
  {
    /* Carve controlling fields from the fuzz bytes. */
    unsigned cov_format   = data[0] & 0x3;             /* 0..3 (invalid included) */
    unsigned delta_glyph  = (data[1] << 8) | data[2];  /* deltaGlyphID */
    unsigned cov_count    = (data[3] << 8) | data[4];  /* inflated glyph/range count */
    unsigned first_glyph  = (data[5] << 8) | data[6];  /* first glyph / rangerec.first */
    unsigned last_extra   = data[7];                   /* tail trim control */

    /* Build a GSUB table body:
       GSUB header (offsets to script/feature/lookup lists), a LookupList with
       one SingleSubstFormat1 subtable whose Coverage offset points at a
       deliberately truncated Coverage table. */

    uint8_t gbuf[512];
    memset (gbuf, 0, sizeof (gbuf));
    uint8_t *g = gbuf;

    /* GSUB header */
    append_be32 (g, 0x00010000);  /* version 1.0 */
    append_be16 (g, 0x000A);      /* scriptListOffset */
    append_be16 (g, 0x000C);      /* featureListOffset */
    append_be16 (g, 0x000E);      /* lookupListOffset */

    /* ScriptList at 0x0A: count=0 */
    append_be16 (g, 0);           /* scriptCount */
    /* FeatureList at 0x0C: count=0 */
    append_be16 (g, 0);           /* featureCount */

    /* LookupList at 0x0E */
    unsigned lookuplist_off = 0x0E;
    append_be16 (g, 1);           /* lookupCount */
    /* lookup offset relative to lookuplist */
    unsigned lookup_off_field = (unsigned) (g - gbuf);
    append_be16 (g, 0);           /* placeholder: lookupOffset[0] */

    /* Lookup table */
    unsigned lookup_off = (unsigned) (g - gbuf);
    append_be16 (g, 1);           /* lookupType = SingleSubst */
    append_be16 (g, 0);           /* lookupFlag */
    append_be16 (g, 1);           /* subTableCount */
    unsigned subtable_off_field = (unsigned) (g - gbuf);
    append_be16 (g, 0);           /* placeholder: subtableOffset[0] */

    /* SingleSubstFormat1 subtable */
    unsigned subtable_off = (unsigned) (g - gbuf);
    append_be16 (g, 1);           /* substFormat = 1 */
    unsigned cov_off_field = (unsigned) (g - gbuf);
    append_be16 (g, 0);           /* placeholder: coverageOffset */
    append_be16 (g, delta_glyph); /* deltaGlyphID (fuzzer owned) */

    /* Coverage table (truncated / malformed) */
    unsigned cov_off = (unsigned) (g - gbuf);
    append_be16 (g, cov_format);  /* coverageFormat (fuzzer owned, maybe invalid) */
    if (cov_format == 1)
    {
      append_be16 (g, cov_count); /* glyphCount: inflated beyond what we emit */
      /* Emit only one glyph id, leaving the declared array truncated. */
      append_be16 (g, first_glyph);
      /* intentionally do not emit the rest -> truncated array */
    }
    else /* treat others (incl. 2) as rangeRecord layout */
    {
      append_be16 (g, cov_count); /* rangeCount: inflated beyond what we emit */
      /* Emit one partial RangeRecord (first, last, startCoverageIndex) but
         truncate its tail so iteration reads past the blob. */
      append_be16 (g, first_glyph);
      /* optionally emit last, optionally trimmed */
      if ((last_extra & 1) == 0)
      {
        append_be16 (g, (first_glyph + last_extra) & 0xFFFF); /* last */
        /* omit startCoverageIndex -> truncated */
      }
      /* else: omit last entirely -> even more truncated */
    }

    /* Patch the offsets now that we know layout. */
    gbuf[lookup_off_field]     = (uint8_t) (((lookup_off - lookuplist_off) >> 8) & 0xFF);
    gbuf[lookup_off_field + 1] = (uint8_t) ((lookup_off - lookuplist_off) & 0xFF);

    gbuf[subtable_off_field]     = (uint8_t) (((subtable_off - lookup_off) >> 8) & 0xFF);
    gbuf[subtable_off_field + 1] = (uint8_t) ((subtable_off - lookup_off) & 0xFF);

    gbuf[cov_off_field]     = (uint8_t) (((cov_off - subtable_off) >> 8) & 0xFF);
    gbuf[cov_off_field + 1] = (uint8_t) ((cov_off - subtable_off) & 0xFF);

    unsigned gsub_len = (unsigned) (g - gbuf);

    hb_blob_t *sblob = build_sfnt_with_gsub (gbuf, gsub_len);
    if (sblob)
    {
      hb_face_t *sface = hb_face_create (sblob, 0);

      /* Seed the glyph set so the coverage filter has something to intersect,
         then drive the per-lookup substitute closure directly: this calls
         OT::SingleSubst::closure -> OT::closure on our malformed coverage. */
      hb_set_t *glyphs = hb_set_create ();
      hb_set_add (glyphs, 0);
      hb_set_add (glyphs, first_glyph & 0xFFFF);
      hb_set_add (glyphs, delta_glyph & 0xFFFF);
      hb_set_add (glyphs, 1);

      /* lookup index 0 is our SingleSubst lookup */
      hb_ot_layout_lookup_substitute_closure (sface, 0, glyphs);

      /* Also exercise collect-lookups + the whole-GSUB substitute closure. */
      hb_set_t *lookups = hb_set_create ();
      hb_ot_layout_collect_lookups (sface, HB_OT_TAG_GSUB,
				    nullptr, nullptr, nullptr, lookups);
      hb_codepoint_t li = HB_SET_VALUE_INVALID;
      while (hb_set_next (lookups, &li))
	hb_ot_layout_lookup_substitute_closure (sface, li, glyphs);

      hb_set_destroy (lookups);
      hb_set_destroy (glyphs);
      hb_face_destroy (sface);
      hb_blob_destroy (sblob);
    }
  }

  /* --- Route 2 (ANCHOR): feed the raw fuzz bytes to hb_subset the same way
     the reference harness does, so the recorded PoC still reaches the closure
     overflow via the subset plan. --- */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      /* keep layout tables so GSUB closure runs */
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'D', 'E', 'F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      const hb_codepoint_t text[] =
	{ 'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	  '3', '@', '_', '%', '&', ')', '*', '$', '!' };
      for (unsigned i = 0; i < sizeof (text) / sizeof (text[0]); i++)
	hb_set_add (codepoints, text[i]);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  return 0;
}