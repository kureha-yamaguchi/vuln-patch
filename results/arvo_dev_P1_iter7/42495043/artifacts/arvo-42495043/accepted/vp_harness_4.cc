#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive GSUB SingleSubst (lookup type 1) closure through the
 * public subsetting API so that OT::closure (hb-ot-layout-gsub-table.hh)
 * iterates (this+coverage) over a malformed Coverage table.
 *
 * Route: hb_subset -> hb_subset_plan_create -> _populate_gids_to_retain
 *        -> _gsub_closure_glyphs_lookups_features
 *        -> hb_ot_layout_lookups_substitute_closure
 *        -> gsub.get_lookup(i).closure() -> SingleSubst::closure
 *        -> hb_iter(this+coverage) -> Coverage walk (RangeRecord/glyphArray read)
 *
 * We build a minimal sfnt container with a GSUB table whose single lookup is
 * a SingleSubst subtable. The Coverage subtable's format + count + entries are
 * carved directly from the fuzz bytes so libFuzzer owns the overrun-controlling
 * fields (rangeCount / glyphCount / entries).
 *
 * To steer AWAY from the unrelated prune_langsys null-set SEGV, we keep the
 * script/feature/langsys structure of GSUB well-formed and minimal so the
 * pruning stage has a valid langsys set to operate on.
 */

static inline void be16 (uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t) (v >> 8);
  p[1] = (uint8_t) (v & 0xff);
}

static inline void be32 (uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t) (v >> 24);
  p[1] = (uint8_t) (v >> 16);
  p[2] = (uint8_t) (v >> 8);
  p[3] = (uint8_t) (v & 0xff);
}

/* Build a GSUB table blob. Returns length, fills *out (caller-provided buffer).
 * The coverage region is driven by the fuzz bytes. */
static unsigned
build_gsub (uint8_t *out, unsigned out_cap,
            const uint8_t *data, size_t size)
{
  /*
   * GSUB layout we emit:
   *   GSUB header (10 bytes): version 1.0, offsets to ScriptList, FeatureList, LookupList
   *   ScriptList: 1 script (DFLT) -> Script -> DefaultLangSys referencing feature 0
   *   FeatureList: 1 feature (liga) -> referencing lookup 0
   *   LookupList: 1 lookup (type 1 SingleSubst) -> 1 subtable
   *   SingleSubst subtable (format 2): coverage offset + glyph count + subst array
   *   Coverage subtable: format/count/entries carved from fuzz bytes
   */

  unsigned p = 0;

  /* We'll lay out sequentially and compute offsets. */
  /* --- GSUB header --- */
  unsigned gsub_start = p;
  unsigned hdr = p;
  p += 10; /* version(4) + scriptList(2) + featureList(2) + lookupList(2) */

  /* --- ScriptList --- */
  unsigned scriptList = p;
  /* ScriptCount(2) + ScriptRecord[1]{ tag(4) + offset(2) } */
  unsigned scriptList_hdr = p;
  p += 2 + 6;
  unsigned script = p;
  /* Script table: DefaultLangSys offset(2) + LangSysCount(2) */
  unsigned script_hdr = p;
  p += 4;
  unsigned langsys = p;
  /* LangSys: LookupOrderOffset(2) + ReqFeatureIndex(2) + FeatureCount(2) + featureIndex[1](2) */
  unsigned langsys_hdr = p;
  p += 8;

  /* --- FeatureList --- */
  unsigned featureList = p;
  /* FeatureCount(2) + FeatureRecord[1]{ tag(4) + offset(2) } */
  unsigned featureList_hdr = p;
  p += 2 + 6;
  unsigned feature = p;
  /* Feature: FeatureParams(2) + LookupCount(2) + lookupIndex[1](2) */
  unsigned feature_hdr = p;
  p += 6;

  /* --- LookupList --- */
  unsigned lookupList = p;
  /* LookupCount(2) + lookupOffset[1](2) */
  unsigned lookupList_hdr = p;
  p += 4;
  unsigned lookup = p;
  /* Lookup: LookupType(2) + LookupFlag(2) + SubTableCount(2) + subtableOffset[1](2) */
  unsigned lookup_hdr = p;
  p += 8;

  /* --- SingleSubst subtable (format 2) --- */
  unsigned subst = p;
  /* SubstFormat(2) + Coverage offset(2) + GlyphCount(2) + substitute[1](2) */
  unsigned subst_hdr = p;
  p += 8;

  /* --- Coverage subtable (fuzz-controlled) --- */
  unsigned coverage = p;

  if (p + 4 > out_cap) return 0;

  /* Carve coverage format and count/entries from the fuzz bytes. */
  uint16_t cov_format = 1;
  if (size >= 2)
    cov_format = (uint16_t) (((data[0] << 8) | data[1]));
  /* keep it in {1,2} so the library takes a real coverage branch */
  cov_format = (uint16_t) (1 + (cov_format & 1));

  uint16_t cov_count = 0;
  if (size >= 4)
    cov_count = (uint16_t) (((data[2] << 8) | data[3]));
  /* Do NOT clamp cov_count: the whole point is to let it overrun the blob.
   * But cap the bytes we actually copy so we don't blow out_cap. */

  /* Coverage header: format(2) + count(2) */
  be16 (out + coverage + 0, cov_format);
  be16 (out + coverage + 2, cov_count);
  p = coverage + 4;

  /* Fill the coverage entry region with remaining fuzz bytes.
   * Format 1: glyphArray[count] each 2 bytes.
   * Format 2: RangeRecord[count] each 6 bytes.
   * We only write as many physical bytes as the fuzzer supplied / fits,
   * deliberately leaving the declared count larger so the read overruns. */
  size_t payload_off = (size >= 4) ? 4 : size;
  size_t avail = (size > payload_off) ? (size - payload_off) : 0;

  /* leave some headroom in the buffer */
  size_t room = (p < out_cap) ? (out_cap - p) : 0;
  size_t to_copy = avail;
  if (to_copy > room) to_copy = room;
  /* Also cap physically so the declared count tends to exceed real entries. */
  if (to_copy > 256) to_copy = 256;

  if (to_copy)
    memcpy (out + p, data + payload_off, to_copy);
  p += (unsigned) to_copy;

  unsigned gsub_end = p;
  unsigned gsub_len = gsub_end - gsub_start;

  /* ---- now fill all the fixed headers ---- */

  /* GSUB header */
  be16 (out + hdr + 0, 1);                 /* major version */
  be16 (out + hdr + 2, 0);                 /* minor version */
  be16 (out + hdr + 4, (uint16_t) (scriptList - gsub_start));
  be16 (out + hdr + 6, (uint16_t) (featureList - gsub_start));
  be16 (out + hdr + 8, (uint16_t) (lookupList - gsub_start));

  /* ScriptList */
  be16 (out + scriptList_hdr + 0, 1);      /* ScriptCount */
  be32 (out + scriptList_hdr + 2, HB_TAG ('D','F','L','T'));
  be16 (out + scriptList_hdr + 6, (uint16_t) (script - scriptList));

  /* Script */
  be16 (out + script_hdr + 0, (uint16_t) (langsys - script)); /* DefaultLangSys */
  be16 (out + script_hdr + 2, 0);          /* LangSysCount */

  /* LangSys */
  be16 (out + langsys_hdr + 0, 0);         /* LookupOrder */
  be16 (out + langsys_hdr + 2, 0xFFFF);    /* ReqFeatureIndex = none */
  be16 (out + langsys_hdr + 4, 1);         /* FeatureCount */
  be16 (out + langsys_hdr + 6, 0);         /* featureIndex[0] */

  /* FeatureList */
  be16 (out + featureList_hdr + 0, 1);     /* FeatureCount */
  be32 (out + featureList_hdr + 2, HB_TAG ('l','i','g','a'));
  be16 (out + featureList_hdr + 6, (uint16_t) (feature - featureList));

  /* Feature */
  be16 (out + feature_hdr + 0, 0);         /* FeatureParams */
  be16 (out + feature_hdr + 2, 1);         /* LookupCount */
  be16 (out + feature_hdr + 4, 0);         /* lookupIndex[0] */

  /* LookupList */
  be16 (out + lookupList_hdr + 0, 1);      /* LookupCount */
  be16 (out + lookupList_hdr + 2, (uint16_t) (lookup - lookupList));

  /* Lookup (type 1 = SingleSubst) */
  be16 (out + lookup_hdr + 0, 1);          /* LookupType */
  be16 (out + lookup_hdr + 2, 0);          /* LookupFlag */
  be16 (out + lookup_hdr + 4, 1);          /* SubTableCount */
  be16 (out + lookup_hdr + 6, (uint16_t) (subst - lookup));

  /* SingleSubst format 2 */
  be16 (out + subst_hdr + 0, 2);           /* SubstFormat 2 */
  be16 (out + subst_hdr + 2, (uint16_t) (coverage - subst)); /* Coverage offset */
  be16 (out + subst_hdr + 4, 1);           /* GlyphCount */
  be16 (out + subst_hdr + 6, 1);           /* substitute[0] */

  (void) gsub_len;
  return gsub_end;
}

/* Build a minimal sfnt wrapping a single GSUB table plus a tiny maxp/cmap/head
 * so the face is usable enough for subsetting to reach GSUB closure. */
static unsigned
build_font (uint8_t *out, unsigned out_cap,
            const uint8_t *data, size_t size)
{
  /* Build GSUB table body into a temp buffer first. */
  static uint8_t gsub_buf[4096];
  unsigned gsub_len = build_gsub (gsub_buf, sizeof (gsub_buf), data, size);
  if (!gsub_len) return 0;

  /* We'll emit the following tables: head, maxp, cmap, GSUB. */
  const unsigned num_tables = 4;
  unsigned header = 12;
  unsigned dir = header + num_tables * 16;

  /* table bodies */
  /* head: 54 bytes minimal */
  /* maxp: 6 bytes (version 0.5) */
  /* cmap: minimal empty table (header only) */
  unsigned head_len = 54;
  unsigned maxp_len = 6;
  unsigned cmap_len = 4; /* version(2) + numTables(2)=0 */

  auto align4 = [](unsigned v) -> unsigned { return (v + 3u) & ~3u; };

  unsigned off = dir;
  unsigned head_off = off; off = align4 (off + head_len);
  unsigned maxp_off = off; off = align4 (off + maxp_len);
  unsigned cmap_off = off; off = align4 (off + cmap_len);
  unsigned gsub_off = off; off = align4 (off + gsub_len);

  unsigned total = off;
  if (total > out_cap) return 0;

  memset (out, 0, total);

  /* sfnt header */
  be32 (out + 0, 0x00010000); /* sfnt version */
  be16 (out + 4, num_tables);
  be16 (out + 6, 0);  /* searchRange etc; not strictly validated */
  be16 (out + 8, 0);
  be16 (out + 10, 0);

  struct { const char *tag; unsigned off; unsigned len; } tabs[4] = {
    { "head", head_off, head_len },
    { "maxp", maxp_off, maxp_len },
    { "cmap", cmap_off, cmap_len },
    { "GSUB", gsub_off, gsub_len },
  };

  /* directory entries must be sorted by tag; "GSUB" < "cmap" < "head" < "maxp"
   * (uppercase < lowercase in ASCII). Emit in sorted order. */
  struct { const char *tag; unsigned off; unsigned len; } sorted[4] = {
    { "GSUB", gsub_off, gsub_len },
    { "cmap", cmap_off, cmap_len },
    { "head", head_off, head_len },
    { "maxp", maxp_off, maxp_len },
  };

  for (unsigned i = 0; i < num_tables; i++)
  {
    uint8_t *e = out + header + i * 16;
    memcpy (e, sorted[i].tag, 4);
    be32 (e + 4, 0);                  /* checksum (ignored) */
    be32 (e + 8, sorted[i].off);
    be32 (e + 12, sorted[i].len);
  }

  /* head table minimal */
  {
    uint8_t *h = out + head_off;
    be32 (h + 0, 0x00010000);  /* version */
    be32 (h + 4, 0);           /* fontRevision */
    be32 (h + 8, 0);           /* checkSumAdjustment */
    be32 (h + 12, 0x5F0F3CF5); /* magicNumber */
    be16 (h + 16, 0);          /* flags */
    be16 (h + 18, 1000);       /* unitsPerEm */
    /* created/modified (8+8) left zero */
    be16 (h + 36, 0);          /* xMin */
    be16 (h + 38, 0);          /* yMin */
    be16 (h + 40, 0);          /* xMax */
    be16 (h + 42, 0);          /* yMax */
    be16 (h + 44, 0);          /* macStyle */
    be16 (h + 46, 8);          /* lowestRecPPEM */
    be16 (h + 48, 2);          /* fontDirectionHint */
    be16 (h + 50, 0);          /* indexToLocFormat */
    be16 (h + 52, 0);          /* glyphDataFormat */
  }

  /* maxp 0.5 */
  {
    uint8_t *m = out + maxp_off;
    be32 (m + 0, 0x00005000);  /* version 0.5 */
    be16 (m + 4, 2);           /* numGlyphs */
  }

  /* cmap empty */
  {
    uint8_t *cm = out + cmap_off;
    be16 (cm + 0, 0);          /* version */
    be16 (cm + 2, 0);          /* numTables */
  }

  /* GSUB body */
  memcpy (out + gsub_off, gsub_buf, gsub_len);

  return total;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 4) return 0;

  alloc_state = size; /* see src/failing-alloc.c */

  static uint8_t font[16384];
  unsigned font_len = build_font (font, sizeof (font), data, size);
  if (!font_len) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) font, font_len,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Keep layout tables (do NOT drop GSUB) so closure runs. Request a few
   * glyphs to seed parent_active_glyphs so SingleSubst::closure actually
   * iterates the coverage. */
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    hb_subset_input_set_drop_hints (input, true);
    hb_subset_input_set_retain_gids (input, false);

    /* Do not drop GSUB -> closure path is driven. */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
    /* Drop GPOS/GDEF to steer away from unrelated paths. */
    hb_set_add (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
    hb_set_add (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

    /* Seed glyph ids directly to populate the glyph set. */
    hb_set_t *gids = hb_subset_input_glyph_set (input);
    hb_set_add (gids, 0);
    hb_set_add (gids, 1);

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);

    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}