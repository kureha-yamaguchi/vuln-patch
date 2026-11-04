#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include <hb-ot.h>

#include <cstdint>
#include <cstddef>
#include <vector>

/* H3: reach OT::context_closure_recurse_lookups through a GSUB Context
 * Format1 (SimpleContext) or Format2 (ClassBasedContext) subtable, instead
 * of the PoC's Format3. The same trusted-count assumption governs the
 * RangeRecord / ClassDef / Coverage arrays reached from this helper.
 *
 * Anchor: the raw (data,size) blob is still fed to hb_face_create exactly
 * as the reference harness does, so the recorded PoC remains a valid seed.
 * Divergence: we additionally synthesise a minimal sfnt whose GSUB holds a
 * Context Format1/2 lookup with fuzz-owned RuleSet/ClassDef offsets and
 * drive it through hb_ot_layout_collect_lookups +
 * hb_ot_layout_lookup_substitute_closure (the per-lookup entry point), a
 * route the generic subset driver does not take.
 */

static inline void be16 (std::vector<uint8_t> &v, unsigned off, uint16_t x)
{
  v[off]   = (uint8_t) (x >> 8);
  v[off+1] = (uint8_t) (x & 0xff);
}
static inline void be32 (std::vector<uint8_t> &v, unsigned off, uint32_t x)
{
  v[off]   = (uint8_t) (x >> 24);
  v[off+1] = (uint8_t) (x >> 16);
  v[off+2] = (uint8_t) (x >> 8);
  v[off+3] = (uint8_t) (x & 0xff);
}

/* Build a single-table sfnt wrapping a fuzz-owned GSUB table. */
static std::vector<uint8_t>
build_sfnt_with_gsub (const uint8_t *gsub, size_t gsub_len)
{
  const unsigned num_tables = 1;
  const unsigned sfnt_hdr = 12;
  const unsigned rec = 16; /* one table record */
  unsigned data_off = sfnt_hdr + rec * num_tables;

  std::vector<uint8_t> v (data_off + gsub_len, 0);

  be32 (v, 0, 0x00010000);      /* sfnt version */
  be16 (v, 4, num_tables);      /* numTables */
  be16 (v, 6, 0);               /* searchRange */
  be16 (v, 8, 0);               /* entrySelector */
  be16 (v, 10, 0);              /* rangeShift */

  /* table record for GSUB */
  v[12] = 'G'; v[13] = 'S'; v[14] = 'U'; v[15] = 'B';
  be32 (v, 16, 0);              /* checksum */
  be32 (v, 20, data_off);       /* offset */
  be32 (v, 24, (uint32_t) gsub_len);

  if (gsub_len)
    memcpy (&v[data_off], gsub, gsub_len);

  return v;
}

/* Synthesise a GSUB table with a ContextSubst (lookup type 5) subtable in
 * Format1 (SimpleContext) or Format2 (ClassBasedContext), splicing the fuzz
 * bytes into the controlling fields. Returns the raw GSUB bytes. */
static std::vector<uint8_t>
build_gsub_context (const uint8_t *fuzz, size_t fn)
{
  /* Choose format 1 or 2 from a fuzz byte. */
  uint8_t fmt_sel = fn > 0 ? fuzz[0] : 0;
  uint16_t subformat = (fmt_sel & 1) ? 2 : 1;

  /* Fuzz-owned small ints driving the trusted counts/offsets. */
  uint16_t a = fn > 2 ? (uint16_t) ((fuzz[1] << 8) | fuzz[2]) : 0;
  uint16_t b = fn > 4 ? (uint16_t) ((fuzz[3] << 8) | fuzz[4]) : 0;
  uint16_t c = fn > 6 ? (uint16_t) ((fuzz[5] << 8) | fuzz[6]) : 0;
  uint16_t d = fn > 8 ? (uint16_t) ((fuzz[7] << 8) | fuzz[8]) : 0;

  /* GSUB header (10 bytes):
   *   majorVersion, minorVersion, scriptListOffset,
   *   featureListOffset, lookupListOffset
   */
  std::vector<uint8_t> g;
  g.resize (10, 0);
  be16 (g, 0, 1);               /* major */
  be16 (g, 2, 0);               /* minor */

  /* Empty ScriptList and FeatureList placed right after header. */
  unsigned script_off = 10;
  /* ScriptList: count=0 (2 bytes) */
  g.resize (script_off + 2, 0);
  be16 (g, script_off, 0);

  unsigned feature_off = (unsigned) g.size ();
  g.resize (feature_off + 2, 0);
  be16 (g, feature_off, 0);     /* FeatureList count=0 */

  unsigned lookup_list_off = (unsigned) g.size ();

  /* LookupList: lookupCount=1, offset[0] */
  g.resize (lookup_list_off + 4, 0);
  be16 (g, lookup_list_off, 1);                 /* lookupCount */

  unsigned lookup_off = (unsigned) g.size ();
  be16 (g, lookup_list_off + 2, lookup_off - lookup_list_off);

  /* Lookup: lookupType=5 (Context), lookupFlag=0,
   *         subTableCount=1, subtableOffset[0] */
  g.resize (lookup_off + 6, 0);
  be16 (g, lookup_off + 0, 5);                  /* lookupType = Context */
  be16 (g, lookup_off + 2, 0);                  /* lookupFlag */
  be16 (g, lookup_off + 4, 1);                  /* subTableCount */

  unsigned subtbl_ptr_off = (unsigned) g.size ();
  g.resize (subtbl_ptr_off + 2, 0);

  unsigned subtbl_off = (unsigned) g.size ();
  be16 (g, subtbl_ptr_off, subtbl_off - lookup_off);

  if (subformat == 1)
  {
    /* ContextFormat1 (SimpleContext):
     *   format(=1), coverageOffset, ruleSetCount, ruleSetOffsets[]
     * We let ruleSetCount and offsets be fuzz-owned so the
     * trusted-count assumption in the closure path is exercised. */
    uint16_t ruleSetCount = (uint16_t) (a & 0x7f);
    unsigned base = subtbl_off;
    g.resize (base + 6 + 2u * ruleSetCount, 0);
    be16 (g, base + 0, 1);                      /* format */
    /* coverage offset: fuzz-owned (may point anywhere) */
    be16 (g, base + 2, b);                      /* coverageOffset */
    be16 (g, base + 4, ruleSetCount);           /* ruleSetCount */
    for (unsigned i = 0; i < ruleSetCount; i++)
    {
      uint16_t ro = (uint16_t) ((c + i * 7u + d) & 0xffff);
      be16 (g, base + 6 + 2u * i, ro);
    }

    /* Append a real Coverage Format2 so the coverage offset can resolve
     * into a RangeRecord array with a fuzz-owned count. */
    unsigned cov_off = (unsigned) g.size () - base;
    /* fix coverage offset to point at our coverage if fuzz left 0 */
    if (b == 0) be16 (g, base + 2, cov_off);

    uint16_t rangeCount = (uint16_t) (a & 0x3f);
    unsigned cov = (unsigned) g.size ();
    g.resize (cov + 4 + 6u * rangeCount, 0);
    be16 (g, cov + 0, 2);                       /* Coverage Format2 */
    be16 (g, cov + 2, rangeCount);              /* rangeCount (trusted) */
    for (unsigned i = 0; i < rangeCount; i++)
    {
      unsigned r = cov + 4 + 6u * i;
      be16 (g, r + 0, (uint16_t) (b + i));      /* startGlyphID */
      be16 (g, r + 2, (uint16_t) (c + i));      /* endGlyphID */
      be16 (g, r + 4, (uint16_t) (d + i));      /* startCoverageIndex */
    }
  }
  else
  {
    /* ContextFormat2 (ClassBasedContext):
     *   format(=2), coverageOffset, classDefOffset,
     *   classSeqRuleSetCount, classSeqRuleSetOffsets[]
     */
    uint16_t classSetCount = (uint16_t) (a & 0x7f);
    unsigned base = subtbl_off;
    g.resize (base + 8 + 2u * classSetCount, 0);
    be16 (g, base + 0, 2);                      /* format */
    be16 (g, base + 2, b);                      /* coverageOffset */
    be16 (g, base + 4, c);                      /* classDefOffset */
    be16 (g, base + 6, classSetCount);          /* classSeqRuleSetCount */
    for (unsigned i = 0; i < classSetCount; i++)
    {
      uint16_t ro = (uint16_t) ((d + i * 5u) & 0xffff);
      be16 (g, base + 8 + 2u * i, ro);
    }

    /* Append a Coverage Format2 and a ClassDef Format2 that the offsets
     * can point to, both with fuzz-owned counts. */
    unsigned cov_off = (unsigned) g.size () - base;
    if (b == 0) be16 (g, base + 2, cov_off);
    uint16_t rangeCount = (uint16_t) (a & 0x3f);
    unsigned cov = (unsigned) g.size ();
    g.resize (cov + 4 + 6u * rangeCount, 0);
    be16 (g, cov + 0, 2);
    be16 (g, cov + 2, rangeCount);
    for (unsigned i = 0; i < rangeCount; i++)
    {
      unsigned r = cov + 4 + 6u * i;
      be16 (g, r + 0, (uint16_t) (b + i));
      be16 (g, r + 2, (uint16_t) (c + i));
      be16 (g, r + 4, (uint16_t) (d + i));
    }

    unsigned cd_off = (unsigned) g.size () - base;
    if (c == 0) be16 (g, base + 4, cd_off);
    /* ClassDef Format2: classFormat(=2), classRangeCount, ranges[] */
    uint16_t cdCount = (uint16_t) (b & 0x3f);
    unsigned cd = (unsigned) g.size ();
    g.resize (cd + 4 + 6u * cdCount, 0);
    be16 (g, cd + 0, 2);
    be16 (g, cd + 2, cdCount);                  /* classRangeCount (trusted) */
    for (unsigned i = 0; i < cdCount; i++)
    {
      unsigned r = cd + 4 + 6u * i;
      be16 (g, r + 0, (uint16_t) (c + i));
      be16 (g, r + 2, (uint16_t) (d + i));
      be16 (g, r + 4, (uint16_t) (a + i));
    }
  }

  /* Point the GSUB header's lookupListOffset at our list. */
  be16 (g, 4, script_off);
  be16 (g, 6, feature_off);
  be16 (g, 8, lookup_list_off);

  return g;
}

/* Drive every GSUB lookup of a face through the per-lookup closure entry
 * point and the lookups-set closure entry point. */
static void
drive_closures (hb_face_t *face)
{
  if (!face) return;

  unsigned count = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
  if (count > 4096) count = 4096; /* keep per-input work small */

  /* Collect lookups, then drive both the set-based and per-index closure. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr, lookups);

  /* Per-lookup entry point (route not used by the generic subset driver). */
  for (unsigned i = 0; i < count; i++)
  {
    hb_set_t *glyphs = hb_set_create ();
    /* Seed the glyph set so intersects() has work to do. */
    for (hb_codepoint_t g = 0; g < 8; g++)
      hb_set_add (glyphs, g);
    hb_ot_layout_lookup_substitute_closure (face, i, glyphs);
    hb_set_destroy (glyphs);
  }

  /* Set-based entry point over the collected lookups. */
  {
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 16; g++)
      hb_set_add (glyphs, g);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);
  }

  hb_set_destroy (lookups);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---- ANCHOR: feed the raw bytes to hb_face_create exactly like the
   * reference harness, so the recorded PoC is still a valid seed and
   * still reaches the GSUB closure path through the subset driver. ---- */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    /* New route: per-lookup and set-based substitute-closure directly,
     * before any subset, so on the fixed build this still runs. */
    drive_closures (face);

    /* Also run the subset path (still the PoC's own route). */
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input),
                  HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
                  HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
                  HB_TAG ('G', 'D', 'E', 'F'));
      hb_set_t *cps = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
        hb_set_add (cps, cp);
      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* ---- EXPLORE: build a synthetic sfnt whose GSUB holds a Context
   * Format1/Format2 subtable with fuzz-owned counts/offsets, so the
   * fuzzer starts inside the SimpleContext / ClassBasedContext dialect
   * (H3) rather than having to discover it from the PoC. Drive the same
   * closure entry points through it. ---- */
  {
    std::vector<uint8_t> gsub = build_gsub_context (data, size);
    std::vector<uint8_t> sfnt = build_sfnt_with_gsub (gsub.data (), gsub.size ());

    hb_blob_t *blob = hb_blob_create ((const char *) sfnt.data (),
                                      (unsigned) sfnt.size (),
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    drive_closures (face);

    /* Also drive this synthetic face through the subset closure, exercising
     * _gsub_closure_glyphs_lookups_features over the Format1/2 subtable. */
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input),
                  HB_TAG ('G', 'S', 'U', 'B'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
                  HB_TAG ('G', 'P', 'O', 'S'));
      hb_set_del (hb_subset_input_drop_tables_set (input),
                  HB_TAG ('G', 'D', 'E', 'F'));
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

  return 0;
}