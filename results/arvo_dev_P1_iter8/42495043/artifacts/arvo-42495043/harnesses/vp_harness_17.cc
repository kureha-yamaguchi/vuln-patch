#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H1: OT::context_closure_recurse_lookups reached via a GSUB whose context
 * subtable is ContextSubst Format1 or Format2 (not Format3 like the PoC).
 *
 * Route: hb_subset() -> hb_subset_plan_create -> _populate_gids_to_retain
 *        -> _gsub_closure_glyphs_lookups_features
 *        -> hb_ot_layout_lookups_substitute_closure
 *        -> GSUB closure over our ContextFormat1/2 subtable.
 *
 * We also open a NEW ROUTE by calling hb_ot_layout_collect_lookups and
 * hb_ot_layout_lookups_substitute_closure DIRECTLY on the face (the public
 * shaping/closure entry point) before the subset call, so the same parsed
 * GSUB state is driven into context_closure_recurse_lookups independently of
 * the subset plan machinery.
 *
 * The fuzz bytes own the GSUB container fields that matter: the context
 * SubstFormat selector, inputCount / glyphCount, LookupRecord.sequenceIndex
 * and lookupListIndex, and the Coverage/ClassDef backing arrays. We DO NOT
 * clamp those to safe values.
 */

static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v) { p[0]=(v>>24)&0xff; p[1]=(v>>16)&0xff; p[2]=(v>>8)&0xff; p[3]=v&0xff; }

/* Build an sfnt with a single GSUB table containing a ContextSubst lookup
 * (Format 1 or 2, selected by the fuzzer) whose counts/indices are carved
 * from the fuzz input. Returns a malloc'd buffer; caller frees. */
static uint8_t *build_font (const uint8_t *data, size_t size, size_t *out_len)
{
  /* Carve controlling fields from the fuzz input. */
  unsigned fmt       = (size > 0) ? (1u + (data[0] & 1u)) : 1u; /* Format 1 or 2 */
  unsigned glyphCount = (size > 1) ? data[1] : 1u;              /* input/rule glyph count */
  unsigned seqIndex   = (size > 2) ? data[2] : 0u;              /* LookupRecord.sequenceIndex */
  unsigned lookupListIndex = (size > 3) ? data[3] : 0u;         /* LookupRecord.lookupListIndex */
  unsigned covRangeCount   = (size > 4) ? data[4] : 1u;         /* CoverageFormat2 rangeCount (can be inflated) */
  unsigned covFirst   = (size > 5) ? data[5] : 0u;
  unsigned covLast    = (size > 6) ? data[6] : 0u;

  /* --- GSUB table layout ---
   * Header (10 bytes): majorVer, minorVer, ScriptList off, FeatureList off, LookupList off
   * ScriptList:  count=1 -> script 'DFLT' -> Script table -> DefaultLangSys -> featureIndex 0
   * FeatureList: count=1 -> feature 'test' -> Feature table -> lookupIndex 0
   * LookupList:  count=1 -> Lookup (type 5 = Context) -> one subtable (ContextFormat1 or 2)
   */

  uint8_t gsub[2048];
  memset (gsub, 0, sizeof (gsub));
  unsigned p = 0;

  /* Header */
  const unsigned hdr = 10;
  /* We'll fill offsets after we lay things out. Reserve. */
  unsigned off_script, off_feature, off_lookup;

  /* ScriptList at hdr */
  off_script = hdr;
  {
    unsigned s = off_script;
    put16 (gsub + s, 1); s += 2;              /* scriptCount */
    gsub[s++]='D'; gsub[s++]='F'; gsub[s++]='L'; gsub[s++]='T'; /* tag */
    unsigned scriptOffFieldAt = s;
    put16 (gsub + s, 0); s += 2;              /* offset to Script (fill) */
    unsigned scriptTableAt = s - off_script;  /* relative to ScriptList */
    put16 (gsub + scriptOffFieldAt, scriptTableAt);

    /* Script table */
    unsigned st = s;
    unsigned defLangFieldAt = st;
    put16 (gsub + st, 0); st += 2;            /* DefaultLangSys offset (fill) */
    put16 (gsub + st, 0); st += 2;            /* langSysCount */
    unsigned langSysRel = st - s;             /* relative to Script table */
    put16 (gsub + defLangFieldAt, langSysRel);

    /* DefaultLangSys */
    put16 (gsub + st, 0); st += 2;            /* lookupOrder */
    put16 (gsub + st, 0xFFFF); st += 2;       /* requiredFeatureIndex */
    put16 (gsub + st, 1); st += 2;            /* featureIndexCount */
    put16 (gsub + st, 0); st += 2;            /* featureIndex[0] */

    p = st;
  }

  /* FeatureList */
  off_feature = p;
  {
    unsigned s = off_feature;
    put16 (gsub + s, 1); s += 2;              /* featureCount */
    gsub[s++]='t'; gsub[s++]='e'; gsub[s++]='s'; gsub[s++]='t'; /* tag */
    unsigned featOffFieldAt = s;
    put16 (gsub + s, 0); s += 2;              /* Feature offset (fill) */
    unsigned featTableRel = s - off_feature;
    put16 (gsub + featOffFieldAt, featTableRel);

    /* Feature table */
    put16 (gsub + s, 0); s += 2;              /* featureParams */
    put16 (gsub + s, 1); s += 2;              /* lookupIndexCount */
    put16 (gsub + s, 0); s += 2;              /* lookupListIndex[0] */

    p = s;
  }

  /* LookupList */
  off_lookup = p;
  {
    unsigned s = off_lookup;
    put16 (gsub + s, 1); s += 2;              /* lookupCount */
    unsigned lookupOffFieldAt = s;
    put16 (gsub + s, 0); s += 2;              /* Lookup offset (fill) */
    unsigned lookupTableRel = s - off_lookup;
    put16 (gsub + lookupOffFieldAt, lookupTableRel);

    /* Lookup table */
    unsigned lt = s;
    put16 (gsub + lt, 5); lt += 2;            /* lookupType = 5 (Context) */
    put16 (gsub + lt, 0); lt += 2;            /* lookupFlag */
    put16 (gsub + lt, 1); lt += 2;            /* subTableCount */
    unsigned subOffFieldAt = lt;
    put16 (gsub + lt, 0); lt += 2;            /* subtable offset (fill) */
    unsigned subTableRel = lt - s;
    put16 (gsub + subOffFieldAt, subTableRel);

    /* ---- Context subtable ---- */
    unsigned sub = lt;

    if (fmt == 1)
    {
      /* ContextFormat1 (SimpleContext):
       *   format(1), coverage offset, ruleSetCount, ruleSetOffsets[]
       * RuleSet: ruleCount, ruleOffsets[]
       * Rule: glyphCount, lookupCount, input[glyphCount-1], lookupRecord[lookupCount]
       */
      unsigned f = sub;
      put16 (gsub + f, 1); f += 2;            /* format */
      unsigned covFieldAt = f;
      put16 (gsub + f, 0); f += 2;            /* coverage offset (fill) */
      put16 (gsub + f, 1); f += 2;            /* ruleSetCount */
      unsigned ruleSetOffFieldAt = f;
      put16 (gsub + f, 0); f += 2;            /* ruleSetOffset[0] (fill) */

      /* RuleSet */
      unsigned rs = f;
      put16 (gsub + ruleSetOffFieldAt, rs - sub);
      put16 (gsub + rs, 1); rs += 2;          /* ruleCount */
      unsigned ruleOffFieldAt = rs;
      put16 (gsub + rs, 0); rs += 2;          /* ruleOffset[0] (fill) */

      /* Rule */
      unsigned ru = rs;
      put16 (gsub + ruleOffFieldAt, ru - f);  /* relative to RuleSet start (f) */
      put16 (gsub + ru, glyphCount & 0xffff); ru += 2;   /* glyphCount (fuzzer owned) */
      put16 (gsub + ru, 1); ru += 2;          /* lookupCount */
      /* input[glyphCount-1]: write a few entries only (truncated vs declared count) */
      unsigned nIn = (glyphCount > 0) ? (glyphCount - 1) : 0;
      unsigned writeIn = nIn > 2 ? 2 : nIn;   /* intentionally under-fill */
      for (unsigned i = 0; i < writeIn; i++) { put16 (gsub + ru, 1); ru += 2; }
      /* LookupRecord[1]: sequenceIndex, lookupListIndex (fuzzer owned) */
      put16 (gsub + ru, seqIndex & 0xffff); ru += 2;
      put16 (gsub + ru, lookupListIndex & 0xffff); ru += 2;

      /* Coverage (Format2, possibly inflated rangeCount) right after. */
      unsigned cov = ru;
      put16 (gsub + covFieldAt, cov - sub);
      put16 (gsub + cov, 2); cov += 2;        /* CoverageFormat2 */
      put16 (gsub + cov, covRangeCount & 0xffff); cov += 2; /* rangeCount (fuzzer owned, may be inflated) */
      /* Write only one actual RangeRecord; declared count may exceed. */
      put16 (gsub + cov, covFirst & 0xffff); cov += 2; /* first */
      put16 (gsub + cov, covLast & 0xffff);  cov += 2; /* last */
      put16 (gsub + cov, 0); cov += 2;        /* startCoverageIndex */

      p = cov;
    }
    else
    {
      /* ContextFormat2 (ClassBasedContext):
       *   format(2), coverage offset, classDef offset, classSetCount, classSetOffsets[]
       * ClassSet: classRuleCount, classRuleOffsets[]
       * ClassRule: glyphCount, lookupCount, class[glyphCount-1], lookupRecord[lookupCount]
       */
      unsigned f = sub;
      put16 (gsub + f, 2); f += 2;            /* format */
      unsigned covFieldAt = f;
      put16 (gsub + f, 0); f += 2;            /* coverage offset (fill) */
      unsigned classDefFieldAt = f;
      put16 (gsub + f, 0); f += 2;            /* classDef offset (fill) */
      put16 (gsub + f, 1); f += 2;            /* classSetCount */
      unsigned classSetOffFieldAt = f;
      put16 (gsub + f, 0); f += 2;            /* classSetOffset[0] (fill) */

      /* ClassSet */
      unsigned cs = f;
      put16 (gsub + classSetOffFieldAt, cs - sub);
      put16 (gsub + cs, 1); cs += 2;          /* classRuleCount */
      unsigned ruleOffFieldAt = cs;
      put16 (gsub + cs, 0); cs += 2;          /* classRuleOffset[0] (fill) */

      /* ClassRule */
      unsigned ru = cs;
      put16 (gsub + ruleOffFieldAt, ru - f);
      put16 (gsub + ru, glyphCount & 0xffff); ru += 2; /* glyphCount */
      put16 (gsub + ru, 1); ru += 2;          /* lookupCount */
      unsigned nIn = (glyphCount > 0) ? (glyphCount - 1) : 0;
      unsigned writeIn = nIn > 2 ? 2 : nIn;
      for (unsigned i = 0; i < writeIn; i++) { put16 (gsub + ru, 1); ru += 2; }
      put16 (gsub + ru, seqIndex & 0xffff); ru += 2;
      put16 (gsub + ru, lookupListIndex & 0xffff); ru += 2;

      /* Coverage (Format2) */
      unsigned cov = ru;
      put16 (gsub + covFieldAt, cov - sub);
      put16 (gsub + cov, 2); cov += 2;
      put16 (gsub + cov, covRangeCount & 0xffff); cov += 2; /* inflated rangeCount */
      put16 (gsub + cov, covFirst & 0xffff); cov += 2;
      put16 (gsub + cov, covLast & 0xffff);  cov += 2;
      put16 (gsub + cov, 0); cov += 2;        /* startCoverageIndex */

      /* ClassDef (Format2) with one range */
      unsigned cd = cov;
      put16 (gsub + classDefFieldAt, cd - sub);
      put16 (gsub + cd, 2); cd += 2;          /* ClassDefFormat2 */
      put16 (gsub + cd, 1); cd += 2;          /* classRangeCount */
      put16 (gsub + cd, covFirst & 0xffff); cd += 2; /* start */
      put16 (gsub + cd, covLast & 0xffff);  cd += 2; /* end */
      put16 (gsub + cd, 1); cd += 2;          /* class */

      p = cd;
    }
  }

  /* Fill GSUB header offsets. */
  put16 (gsub + 0, 1);                 /* majorVersion */
  put16 (gsub + 2, 0);                 /* minorVersion */
  put16 (gsub + 4, off_script);
  put16 (gsub + 6, off_feature);
  put16 (gsub + 8, off_lookup);

  unsigned gsub_len = p;
  if (gsub_len > sizeof (gsub)) return nullptr;

  /* --- sfnt wrapper with one table (GSUB) --- */
  const unsigned numTables = 1;
  const unsigned sfnt_hdr = 12;
  const unsigned rec = 16;
  unsigned total = sfnt_hdr + numTables * rec + ((gsub_len + 3) & ~3u);

  uint8_t *buf = (uint8_t *) malloc (total);
  if (!buf) return nullptr;
  memset (buf, 0, total);

  put32 (buf + 0, 0x00010000);        /* sfnt version */
  put16 (buf + 4, numTables);
  put16 (buf + 6, 16);                 /* searchRange (approx, unchecked) */
  put16 (buf + 8, 0);                  /* entrySelector */
  put16 (buf + 10, 0);                 /* rangeShift */

  unsigned gsub_off = sfnt_hdr + numTables * rec;
  uint8_t *r = buf + sfnt_hdr;
  r[0]='G'; r[1]='S'; r[2]='U'; r[3]='B';
  put32 (r + 4, 0);                    /* checksum */
  put32 (r + 8, gsub_off);
  put32 (r + 12, gsub_len);

  memcpy (buf + gsub_off, gsub, gsub_len);

  *out_len = total;
  return buf;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  size_t font_len = 0;
  uint8_t *font = build_font (data, size, &font_len);
  if (!font) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) font, (unsigned) font_len,
                                    HB_MEMORY_MODE_WRITABLE, font, free);
  hb_face_t *face = hb_face_create (blob, 0);
  hb_blob_destroy (blob); /* face owns a reference */

  /* NEW ROUTE: drive the parsed GSUB state directly through the public
   * layout-closure entry point, independent of the subset plan. This reaches
   * hb_ot_layout_lookups_substitute_closure -> context_closure_recurse_lookups
   * over our ContextFormat1/2 subtable. */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    /* Seed with a handful of glyph ids so closure has active glyphs. */
    for (hb_codepoint_t g = 0; g < 8; g++)
      hb_set_add (glyphs, g);

    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
  }

  /* Anchor route: run the full subset path, keeping layout tables so the
   * GSUB context closure runs through the plan machinery too. */
  {
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      bool drop_hints = (size > 7) ? (data[7] & 1u) : false;
      bool retain_gids = (size > 7) ? (data[7] & 2u) : false;
      hb_subset_input_set_drop_hints (input, drop_hints);
      hb_subset_input_set_retain_gids (input, retain_gids);

      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *codepoints = hb_subset_input_unicode_set (input);
      for (hb_codepoint_t cp = 'A'; cp <= 'Z'; cp++)
        hb_set_add (codepoints, cp);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }
  }

  hb_face_destroy (face);
  return 0;
}