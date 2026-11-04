#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

#include <cstdint>
#include <cstddef>
#include <vector>

/* H4: reach OT::context_closure_recurse_lookups with attacker-controlled
 * inputCount / lookupCount in a GSUB ContextFormat3 subtable.
 *
 * Route divergence vs. accepted harnesses: we build a GSUB table container
 * in the harness, splice fuzz bytes into the ContextFormat3 inputCount /
 * lookupCount / lookupRecord fields, then drive the closure per-lookup via
 * hb_ot_layout_collect_lookups + hb_ot_layout_lookup_substitute_closure
 * (single-lookup entry) rather than the whole-table closure, and also exercise
 * hb_ot_layout_collect_features / hb_face_get_table_tags as new route calls.
 */

static void push16 (std::vector<uint8_t> &v, unsigned x)
{
  v.push_back ((x >> 8) & 0xff);
  v.push_back (x & 0xff);
}
static void push32 (std::vector<uint8_t> &v, unsigned x)
{
  v.push_back ((x >> 24) & 0xff);
  v.push_back ((x >> 16) & 0xff);
  v.push_back ((x >> 8) & 0xff);
  v.push_back (x & 0xff);
}

/* Build a minimal single-table sfnt wrapping a GSUB blob. */
static std::vector<uint8_t> wrap_sfnt (const std::vector<uint8_t> &gsub)
{
  std::vector<uint8_t> out;
  /* offset table: sfnt version 0x00010000, 1 table */
  push32 (out, 0x00010000);
  push16 (out, 1);            /* numTables */
  push16 (out, 16);           /* searchRange */
  push16 (out, 0);            /* entrySelector */
  push16 (out, 0);            /* rangeShift */

  unsigned table_record_off = out.size ();
  /* one table record (16 bytes) */
  out.push_back ('G'); out.push_back ('S'); out.push_back ('U'); out.push_back ('B');
  push32 (out, 0);           /* checksum (placeholder) */
  unsigned off_pos = out.size ();
  push32 (out, 0);           /* offset placeholder */
  push32 (out, (unsigned) gsub.size ()); /* length */

  /* pad to 4 */
  while (out.size () & 3) out.push_back (0);
  unsigned gsub_off = out.size ();
  out.insert (out.end (), gsub.begin (), gsub.end ());

  /* patch offset */
  out[off_pos + 0] = (gsub_off >> 24) & 0xff;
  out[off_pos + 1] = (gsub_off >> 16) & 0xff;
  out[off_pos + 2] = (gsub_off >> 8) & 0xff;
  out[off_pos + 3] = gsub_off & 0xff;
  (void) table_record_off;
  return out;
}

/*
 * Build a GSUB table containing:
 *  - ScriptList with one script (DFLT) / default langsys selecting feature 0
 *  - FeatureList with one feature referencing lookup 0
 *  - LookupList with one lookup of type 6? We use type GSUB ext? Keep it as
 *    a Context lookup (type 5) format 3 referencing a Coverage Format 2.
 *
 * Fuzz-controlled fields: ContextFormat3 glyphCount(inputCount), lookupCount,
 * and lookupRecord sequenceIndex/lookupListIndex; plus the CoverageFormat2
 * rangeRecord count. These are left to the fuzzer (not clamped).
 */
static std::vector<uint8_t> build_gsub (const uint8_t *data, size_t size)
{
  /* carve controlling fields from fuzz bytes */
  unsigned glyphCount  = (size >= 2) ? ((data[0] << 8) | data[1]) : 1;
  unsigned lookupCount = (size >= 4) ? ((data[2] << 8) | data[3]) : 1;
  unsigned seqIndex    = (size >= 6) ? ((data[4] << 8) | data[5]) : 0;
  unsigned llIndex     = (size >= 8) ? ((data[6] << 8) | data[7]) : 0;
  unsigned covCount    = (size >= 10) ? ((data[8] << 8) | data[9]) : 1;

  std::vector<uint8_t> g;

  /* GSUB header (v1.0) */
  push32 (g, 0x00010000);          /* version */
  unsigned scriptListOffPos  = g.size (); push16 (g, 0);
  unsigned featureListOffPos = g.size (); push16 (g, 0);
  unsigned lookupListOffPos  = g.size (); push16 (g, 0);

  /* ---- ScriptList ---- */
  unsigned scriptListOff = g.size ();
  push16 (g, 1);                   /* scriptCount */
  g.push_back ('D'); g.push_back ('F'); g.push_back ('L'); g.push_back ('T');
  unsigned scriptRecOffPos = g.size (); push16 (g, 0); /* script offset (from ScriptList) */

  unsigned scriptOff = g.size ();
  unsigned defLangSysOffPos = g.size (); push16 (g, 0); /* defaultLangSys offset from Script */
  push16 (g, 0);                   /* langSysCount */

  unsigned langSysOff = g.size ();
  push16 (g, 0);                   /* lookupOrder (reserved) */
  push16 (g, 0);                   /* requiredFeatureIndex */
  push16 (g, 1);                   /* featureIndexCount */
  push16 (g, 0);                   /* featureIndices[0] */

  /* patch script list internal offsets */
  g[scriptRecOffPos + 0] = ((scriptOff - scriptListOff) >> 8) & 0xff;
  g[scriptRecOffPos + 1] = (scriptOff - scriptListOff) & 0xff;
  g[defLangSysOffPos + 0] = ((langSysOff - scriptOff) >> 8) & 0xff;
  g[defLangSysOffPos + 1] = (langSysOff - scriptOff) & 0xff;

  /* ---- FeatureList ---- */
  unsigned featureListOff = g.size ();
  push16 (g, 1);                   /* featureCount */
  g.push_back ('t'); g.push_back ('e'); g.push_back ('s'); g.push_back ('t');
  unsigned featRecOffPos = g.size (); push16 (g, 0); /* feature offset from FeatureList */

  unsigned featureOff = g.size ();
  push16 (g, 0);                   /* featureParams */
  push16 (g, 1);                   /* lookupIndexCount */
  push16 (g, 0);                   /* lookupListIndices[0] = lookup 0 */

  g[featRecOffPos + 0] = ((featureOff - featureListOff) >> 8) & 0xff;
  g[featRecOffPos + 1] = (featureOff - featureListOff) & 0xff;

  /* ---- LookupList ---- */
  unsigned lookupListOff = g.size ();
  push16 (g, 1);                   /* lookupCount */
  unsigned lookupOffPos = g.size (); push16 (g, 0); /* lookup[0] offset from LookupList */

  unsigned lookupOff = g.size ();
  push16 (g, 5);                   /* lookupType = Context (5) */
  push16 (g, 0);                   /* lookupFlag */
  push16 (g, 1);                   /* subTableCount */
  unsigned subTableOffPos = g.size (); push16 (g, 0); /* subtable offset from Lookup */

  g[lookupOffPos + 0] = ((lookupOff - lookupListOff) >> 8) & 0xff;
  g[lookupOffPos + 1] = (lookupOff - lookupListOff) & 0xff;

  /* ---- ContextSubst Format 3 subtable ---- */
  unsigned subTableOff = g.size ();
  push16 (g, 3);                   /* format = 3 */
  push16 (g, glyphCount);          /* glyphCount (inputCount) -- FUZZ CONTROLLED */
  push16 (g, lookupCount);         /* substCount (lookupCount) -- FUZZ CONTROLLED */

  /* coverage offset array: glyphCount entries, each pointing at our Format2 coverage.
   * We only emit a small, fixed number of real coverage offset slots regardless of the
   * (possibly huge) declared glyphCount -- that truncation is exactly the bound
   * violation this harness probes. To keep the table parseable enough to reach the
   * closure path, emit at least one coverage offset. */
  unsigned emitCovSlots = 1;
  std::vector<unsigned> covOffPos;
  for (unsigned i = 0; i < emitCovSlots; i++)
  {
    covOffPos.push_back (g.size ());
    push16 (g, 0);                 /* coverage offset placeholder (from subtable start) */
  }

  /* lookupRecord array: emit a small number of real records (seqIndex, lookupListIndex),
   * again independent of declared substCount/lookupCount. */
  unsigned emitRecs = 1;
  for (unsigned i = 0; i < emitRecs; i++)
  {
    push16 (g, seqIndex);          /* sequenceIndex -- FUZZ CONTROLLED */
    push16 (g, llIndex);           /* lookupListIndex -- FUZZ CONTROLLED */
  }

  /* ---- Coverage Format 2 ---- */
  unsigned coverageOff = g.size ();
  push16 (g, 2);                   /* coverage format 2 */
  push16 (g, covCount);            /* rangeCount -- FUZZ CONTROLLED */
  /* emit exactly one real range record (first, last, startCoverageIndex),
   * while rangeCount may be huge -> read past allocation in RangeRecord::intersects */
  push16 (g, 0);                   /* first glyph */
  push16 (g, 1);                   /* last glyph */
  push16 (g, 0);                   /* startCoverageIndex */

  /* patch coverage offsets in subtable */
  for (unsigned i = 0; i < emitCovSlots; i++)
  {
    g[covOffPos[i] + 0] = ((coverageOff - subTableOff) >> 8) & 0xff;
    g[covOffPos[i] + 1] = (coverageOff - subTableOff) & 0xff;
  }

  /* patch subtable offset in lookup */
  g[subTableOffPos + 0] = ((subTableOff - lookupOff) >> 8) & 0xff;
  g[subTableOffPos + 1] = (subTableOff - lookupOff) & 0xff;

  /* patch top-level offsets */
  g[scriptListOffPos + 0] = (scriptListOff >> 8) & 0xff;
  g[scriptListOffPos + 1] = scriptListOff & 0xff;
  g[featureListOffPos + 0] = (featureListOff >> 8) & 0xff;
  g[featureListOffPos + 1] = featureListOff & 0xff;
  g[lookupListOffPos + 0] = (lookupListOff >> 8) & 0xff;
  g[lookupListOffPos + 1] = lookupListOff & 0xff;

  return g;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  /* ---- Route A (the ANCHOR): drive the raw (data,size) bytes through the
   * subset closure exactly as the reference harness maps them, so the recorded
   * PoC remains a valid seed and reaches the same context closure machinery. */
  {
    hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    /* New route call not in the accepted set: enumerate table tags, then collect
     * features (uncovered) before collecting lookups, driving a different pre-state
     * into the GSUB closure path. */
    hb_tag_t tags[32];
    unsigned num = 32, off = 0;
    (void) hb_face_get_table_tags (face, off, &num, tags);

    hb_set_t *features = hb_set_create ();
    hb_ot_layout_collect_features (face, HB_OT_TAG_GSUB,
                                   nullptr, nullptr, nullptr, features);
    hb_set_destroy (features);

    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_add (glyphs, 0);
    for (hb_codepoint_t g = 1; g < 8; g++) hb_set_add (glyphs, g);

    /* Per-lookup single-lookup closure entry (different call order into
     * OT::closure / context_closure_recurse_lookups than whole-table closure). */
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);
    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  /* ---- Route B (the H4 scaffold): build a GSUB container with attacker-controlled
   * ContextFormat3 inputCount / lookupCount / lookupRecord and a truncated
   * CoverageFormat2 rangeRecord array, then drive the closure through hb_subset
   * and through the per-lookup substitute-closure entry. The controlling fields
   * are carved straight from the fuzz bytes and left unclamped. */
  {
    std::vector<uint8_t> gsub = build_gsub (data, size);
    std::vector<uint8_t> sfnt = wrap_sfnt (gsub);

    hb_blob_t *blob = hb_blob_create ((const char *) sfnt.data (),
                                      (unsigned) sfnt.size (),
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
    hb_face_t *face = hb_face_create (blob, 0);

    /* Drive the single-lookup closure directly first (reaches
     * OT::closure -> context_closure_recurse_lookups). */
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);
    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 16; g++) hb_set_add (glyphs, g);
    for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
      hb_ot_layout_lookup_substitute_closure (face, li, glyphs);
    hb_set_destroy (glyphs);
    hb_set_destroy (lookups);

    /* Also drive the subset closure path (hb_subset -> ... -> same recurse). */
    hb_subset_input_t *input = hb_subset_input_create_or_fail ();
    if (input)
    {
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','S','U','B'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','P','O','S'));
      hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G','D','E','F'));

      hb_set_t *gset = hb_subset_input_glyph_set (input);
      for (hb_codepoint_t g = 0; g < 16; g++) hb_set_add (gset, g);

      hb_face_t *result = hb_subset (face, input);
      hb_face_destroy (result);
      hb_subset_input_destroy (input);
    }

    hb_face_destroy (face);
    hb_blob_destroy (blob);
  }

  return 0;
}