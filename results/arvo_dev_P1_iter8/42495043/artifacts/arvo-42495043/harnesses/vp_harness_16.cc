#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"
#include "hb-ot-layout.h"

#include <cstdint>
#include <cstddef>
#include <vector>

// Big-endian helpers
static void put16(std::vector<uint8_t> &b, unsigned v) {
  b.push_back((v >> 8) & 0xff);
  b.push_back(v & 0xff);
}
static void put32(std::vector<uint8_t> &b, unsigned v) {
  b.push_back((v >> 24) & 0xff);
  b.push_back((v >> 16) & 0xff);
  b.push_back((v >> 8) & 0xff);
  b.push_back(v & 0xff);
}

// Build a GSUB table with a ContextSubst Format2 (class-based) lookup.
// The controlling fields (inputCount, class indices, sequenceIndex,
// coverage/classdef counts) are carved from the fuzz bytes without clamping.
static std::vector<uint8_t> build_gsub(const uint8_t *d, size_t n) {
  // Pull controlling values from fuzz bytes.
  auto rd = [&](size_t i, unsigned def) -> unsigned {
    return i < n ? d[i] : def;
  };

  unsigned subst_format = 1 + (rd(0, 0) & 1);        // 1 or 2 (SimpleContext / ClassBasedContext)
  unsigned input_glyph_count = rd(1, 2);             // glyphCount in rule, fuzzer-owned
  unsigned class_count = rd(2, 2);                   // ClassDef / class array count
  unsigned seq_index = rd(3, 0);                     // LookupRecord.sequenceIndex (unclamped!)
  unsigned lookup_list_index = rd(4, 0) & 0x7f;      // recurse target
  unsigned cov_count = rd(5, 2);                     // Coverage count (may be inflated)
  unsigned range_first = ((unsigned)rd(6, 0) << 8) | rd(7, 1);
  unsigned range_last  = ((unsigned)rd(8, 0) << 8) | rd(9, 2);

  std::vector<uint8_t> gsub;

  // GSUB header: version 1.0, ScriptList, FeatureList, LookupList offsets.
  put32(gsub, 0x00010000);
  size_t off_scriptlist = gsub.size(); put16(gsub, 0);
  size_t off_featurelist = gsub.size(); put16(gsub, 0);
  size_t off_lookuplist = gsub.size(); put16(gsub, 0);

  // --- ScriptList ---
  unsigned pos_scriptlist = gsub.size();
  // one script: 'DFLT'
  put16(gsub, 1);              // scriptCount
  gsub.push_back('D'); gsub.push_back('F'); gsub.push_back('L'); gsub.push_back('T');
  size_t off_script = gsub.size(); put16(gsub, 0);
  unsigned pos_script = gsub.size();
  // Script: defaultLangSys offset + langSysCount
  size_t off_defls = gsub.size(); put16(gsub, 0);
  put16(gsub, 0);              // langSysCount
  unsigned pos_defls = gsub.size();
  // LangSys: lookupOrder, requiredFeatureIndex, featureIndexCount, featureIndex[]
  put16(gsub, 0);
  put16(gsub, 0xffff);
  put16(gsub, 1);
  put16(gsub, 0);             // feature index 0
  // patch script offsets
  gsub[off_script]   = ((pos_script - pos_scriptlist) >> 8) & 0xff;
  gsub[off_script+1] = (pos_script - pos_scriptlist) & 0xff;
  gsub[off_defls]    = ((pos_defls - pos_script) >> 8) & 0xff;
  gsub[off_defls+1]  = (pos_defls - pos_script) & 0xff;

  // --- FeatureList ---
  unsigned pos_featurelist = gsub.size();
  put16(gsub, 1);                           // featureCount
  gsub.push_back('t'); gsub.push_back('e'); gsub.push_back('s'); gsub.push_back('t');
  size_t off_feature = gsub.size(); put16(gsub, 0);
  unsigned pos_feature = gsub.size();
  put16(gsub, 0);                           // featureParams
  put16(gsub, 1);                           // lookupIndexCount
  put16(gsub, 0);                           // lookupListIndex 0
  gsub[off_feature]   = ((pos_feature - pos_featurelist) >> 8) & 0xff;
  gsub[off_feature+1] = (pos_feature - pos_featurelist) & 0xff;

  // --- LookupList ---
  unsigned pos_lookuplist = gsub.size();
  // two lookups: 0 = context lookup (type 5), 1 = a simple single-subst target
  put16(gsub, 2);                           // lookupCount
  size_t off_lk0 = gsub.size(); put16(gsub, 0);
  size_t off_lk1 = gsub.size(); put16(gsub, 0);

  // Lookup 0: type 5 (context substitution)
  unsigned pos_lk0 = gsub.size();
  put16(gsub, 5);                           // lookupType = context
  put16(gsub, 0);                           // lookupFlag
  put16(gsub, 1);                           // subTableCount
  size_t off_sub0 = gsub.size(); put16(gsub, 0);
  unsigned pos_sub0 = gsub.size();

  // ContextSubst subtable (Format1 or Format2)
  if (subst_format == 2) {
    // Format2: class-based context
    put16(gsub, 2);                         // substFormat = 2
    size_t off_cov = gsub.size(); put16(gsub, 0);
    size_t off_classdef = gsub.size(); put16(gsub, 0);
    put16(gsub, 1);                         // classSetCount
    size_t off_cset = gsub.size(); put16(gsub, 0);

    // Coverage table (Format1 glyph array) — count is fuzzer-owned/inflatable
    unsigned pos_cov = gsub.size();
    gsub[off_cov]   = ((pos_cov - pos_sub0) >> 8) & 0xff;
    gsub[off_cov+1] = (pos_cov - pos_sub0) & 0xff;
    put16(gsub, 1);                         // coverage format 1
    put16(gsub, cov_count);                 // glyphCount (may exceed real array -> OOB sibling)
    put16(gsub, 1);                         // glyph 1
    put16(gsub, 2);                         // glyph 2

    // ClassDef (Format2 range-based) — count fuzzer-owned
    unsigned pos_classdef = gsub.size();
    gsub[off_classdef]   = ((pos_classdef - pos_sub0) >> 8) & 0xff;
    gsub[off_classdef+1] = (pos_classdef - pos_sub0) & 0xff;
    put16(gsub, 2);                         // classFormat 2
    put16(gsub, class_count);               // rangeCount (fuzzer-owned, can be inflated)
    put16(gsub, range_first);               // RangeRecord.first
    put16(gsub, range_last);                // RangeRecord.last
    put16(gsub, 1);                         // class

    // ClassSet
    unsigned pos_cset = gsub.size();
    gsub[off_cset]   = ((pos_cset - pos_sub0) >> 8) & 0xff;
    gsub[off_cset+1] = (pos_cset - pos_sub0) & 0xff;
    put16(gsub, 1);                         // classRuleCount
    size_t off_rule = gsub.size(); put16(gsub, 0);

    unsigned pos_rule = gsub.size();
    gsub[off_rule]   = ((pos_rule - pos_cset) >> 8) & 0xff;
    gsub[off_rule+1] = (pos_rule - pos_cset) & 0xff;
    // ClassRule: glyphCount, lookupCount, input[glyphCount-1], lookupRecord[]
    put16(gsub, input_glyph_count);         // glyphCount (inputCount) — fuzzer-owned
    put16(gsub, 1);                         // seqLookupCount
    // input class array (glyphCount-1 entries); emit a small fixed array,
    // deliberately mismatched against the declared glyphCount above.
    put16(gsub, class_count & 0xffff);
    put16(gsub, 1);
    // LookupRecord: sequenceIndex (unclamped!), lookupListIndex
    put16(gsub, seq_index);                 // sequenceIndex — the controlling off-by-one field
    put16(gsub, lookup_list_index);
  } else {
    // Format1: simple context (glyph-based rule sets)
    put16(gsub, 1);                         // substFormat = 1
    size_t off_cov = gsub.size(); put16(gsub, 0);
    put16(gsub, 1);                         // ruleSetCount
    size_t off_rset = gsub.size(); put16(gsub, 0);

    unsigned pos_cov = gsub.size();
    gsub[off_cov]   = ((pos_cov - pos_sub0) >> 8) & 0xff;
    gsub[off_cov+1] = (pos_cov - pos_sub0) & 0xff;
    put16(gsub, 1);                         // coverage format 1
    put16(gsub, cov_count);                 // glyphCount (inflatable)
    put16(gsub, 1);
    put16(gsub, 2);

    unsigned pos_rset = gsub.size();
    gsub[off_rset]   = ((pos_rset - pos_sub0) >> 8) & 0xff;
    gsub[off_rset+1] = (pos_rset - pos_sub0) & 0xff;
    put16(gsub, 1);                         // ruleCount
    size_t off_rule = gsub.size(); put16(gsub, 0);

    unsigned pos_rule = gsub.size();
    gsub[off_rule]   = ((pos_rule - pos_rset) >> 8) & 0xff;
    gsub[off_rule+1] = (pos_rule - pos_rset) & 0xff;
    put16(gsub, input_glyph_count);         // glyphCount (inputCount) — fuzzer-owned
    put16(gsub, 1);                         // seqLookupCount
    put16(gsub, 2);                         // input[0] (glyphCount-1 expected, mismatched)
    put16(gsub, seq_index);                 // sequenceIndex — controlling field
    put16(gsub, lookup_list_index);
  }

  // Lookup 1: type 1 (single subst), format 1, coverage + delta
  unsigned pos_lk1 = gsub.size();
  put16(gsub, 1);                           // lookupType = single
  put16(gsub, 0);                           // lookupFlag
  put16(gsub, 1);                           // subTableCount
  size_t off_sub1 = gsub.size(); put16(gsub, 0);
  unsigned pos_sub1 = gsub.size();
  put16(gsub, 1);                           // substFormat 1
  size_t off_cov1 = gsub.size(); put16(gsub, 0);
  put16(gsub, 1);                           // deltaGlyphID
  unsigned pos_cov1 = gsub.size();
  gsub[off_cov1]   = ((pos_cov1 - pos_sub1) >> 8) & 0xff;
  gsub[off_cov1+1] = (pos_cov1 - pos_sub1) & 0xff;
  put16(gsub, 1);                           // coverage format 1
  put16(gsub, 1);                           // glyphCount
  put16(gsub, 1);

  // patch lookup sub-table offsets
  gsub[off_sub0]   = ((pos_sub0 - pos_lk0) >> 8) & 0xff;
  gsub[off_sub0+1] = (pos_sub0 - pos_lk0) & 0xff;
  gsub[off_sub1]   = ((pos_sub1 - pos_lk1) >> 8) & 0xff;
  gsub[off_sub1+1] = (pos_sub1 - pos_lk1) & 0xff;
  gsub[off_lk0]    = ((pos_lk0 - pos_lookuplist) >> 8) & 0xff;
  gsub[off_lk0+1]  = (pos_lk0 - pos_lookuplist) & 0xff;
  gsub[off_lk1]    = ((pos_lk1 - pos_lookuplist) >> 8) & 0xff;
  gsub[off_lk1+1]  = (pos_lk1 - pos_lookuplist) & 0xff;

  // patch top-level offsets
  gsub[off_scriptlist]    = ((pos_scriptlist) >> 8) & 0xff;
  gsub[off_scriptlist+1]  = (pos_scriptlist) & 0xff;
  gsub[off_featurelist]   = ((pos_featurelist) >> 8) & 0xff;
  gsub[off_featurelist+1] = (pos_featurelist) & 0xff;
  gsub[off_lookuplist]    = ((pos_lookuplist) >> 8) & 0xff;
  gsub[off_lookuplist+1]  = (pos_lookuplist) & 0xff;

  return gsub;
}

// Assemble a minimal sfnt with a single GSUB table.
static hb_blob_t *build_face_blob(const std::vector<uint8_t> &gsub) {
  std::vector<uint8_t> sfnt;
  put32(sfnt, 0x00010000);          // sfnt version
  put16(sfnt, 1);                   // numTables
  put16(sfnt, 16);                  // searchRange
  put16(sfnt, 0);                   // entrySelector
  put16(sfnt, 0);                   // rangeShift

  unsigned table_dir_off = sfnt.size();
  // one table record: tag, checksum, offset, length
  sfnt.push_back('G'); sfnt.push_back('S'); sfnt.push_back('U'); sfnt.push_back('B');
  put32(sfnt, 0);                   // checksum
  size_t off_off = sfnt.size(); put32(sfnt, 0);
  put32(sfnt, (unsigned)gsub.size());
  (void)table_dir_off;

  unsigned data_off = sfnt.size();
  sfnt[off_off]   = (data_off >> 24) & 0xff;
  sfnt[off_off+1] = (data_off >> 16) & 0xff;
  sfnt[off_off+2] = (data_off >> 8) & 0xff;
  sfnt[off_off+3] = data_off & 0xff;
  sfnt.insert(sfnt.end(), gsub.begin(), gsub.end());

  return hb_blob_create((const char *)sfnt.data(), sfnt.size(),
                        HB_MEMORY_MODE_COPY, nullptr, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 10) return 0;

  // ---- Route A (NEW): drive hb_ot_layout_lookups_substitute_closure directly
  // over a GSUB whose context subtable is Format1/Format2 (ClassBased/Simple),
  // reaching context_closure_recurse_lookups with a fuzzer-owned sequenceIndex. ----
  std::vector<uint8_t> gsub = build_gsub(data, size);
  hb_blob_t *fblob = build_face_blob(gsub);
  hb_face_t *face = hb_face_create(fblob, 0);

  // Collect lookups from the GSUB, then run the substitute-closure directly.
  hb_set_t *lookups = hb_set_create();
  hb_ot_layout_collect_lookups(face, HB_OT_TAG_GSUB,
                               nullptr, nullptr, nullptr, lookups);

  hb_set_t *glyphs = hb_set_create();
  // Seed closure with glyphs that intersect the constructed coverage/classdef.
  hb_set_add(glyphs, 0);
  hb_set_add(glyphs, 1);
  hb_set_add(glyphs, 2);
  // Let the fuzzer inject extra seed glyphs from the tail bytes.
  for (size_t i = 10; i + 1 < size && i < 40; i += 2) {
    unsigned g = ((unsigned)data[i] << 8) | data[i + 1];
    hb_set_add(glyphs, g & 0xffff);
  }

  // Direct public entry into the touched region (not called by accepted harnesses).
  hb_ot_layout_lookups_substitute_closure(face, lookups, glyphs);

  // Also exercise the single-lookup-index variant to vary the call path.
  hb_codepoint_t li = HB_SET_VALUE_INVALID;
  if (hb_set_next(lookups, &li)) {
    hb_set_t *glyphs2 = hb_set_create();
    hb_set_add(glyphs2, 1);
    hb_set_add(glyphs2, 2);
    hb_ot_layout_lookup_substitute_closure(face, li, glyphs2);
    hb_set_destroy(glyphs2);
  }

  hb_set_destroy(glyphs);
  hb_set_destroy(lookups);

  // ---- Route B: drive the same constructed GSUB through the subset plan,
  // which reaches the same closure helper via _gsub_closure_glyphs_lookups_features. ----
  hb_subset_input_t *input = hb_subset_input_create_or_fail();
  if (input) {
    hb_subset_input_set_drop_hints(input, false);
    hb_subset_input_set_retain_gids(input, true);
    // keep layout tables so GSUB closure runs
    hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G', 'S', 'U', 'B'));
    hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G', 'P', 'O', 'S'));
    hb_set_del(hb_subset_input_drop_tables_set(input), HB_TAG('G', 'D', 'E', 'F'));

    hb_set_t *cps = hb_subset_input_unicode_set(input);
    hb_set_add(cps, 'A');
    hb_set_add(cps, 'B');

    hb_face_t *result = hb_subset(face, input);
    hb_face_destroy(result);
    hb_subset_input_destroy(input);
  }

  hb_face_destroy(face);
  hb_blob_destroy(fblob);

  // ---- Route C: also feed the RAW fuzz bytes (the PoC dialect) through subset,
  // so the recorded PoC remains a valid seed that exercises the Format3 anchor. ----
  hb_blob_t *rawblob = hb_blob_create((const char *)data, size,
                                      HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *rawface = hb_face_create(rawblob, 0);

  hb_subset_input_t *rinput = hb_subset_input_create_or_fail();
  if (rinput) {
    hb_set_del(hb_subset_input_drop_tables_set(rinput), HB_TAG('G', 'S', 'U', 'B'));
    hb_set_del(hb_subset_input_drop_tables_set(rinput), HB_TAG('G', 'P', 'O', 'S'));
    hb_set_del(hb_subset_input_drop_tables_set(rinput), HB_TAG('G', 'D', 'E', 'F'));
    hb_set_t *rcps = hb_subset_input_unicode_set(rinput);
    hb_set_add(rcps, 'A');
    hb_face_t *rres = hb_subset(rawface, rinput);
    hb_face_destroy(rres);
    hb_subset_input_destroy(rinput);
  }

  hb_face_destroy(rawface);
  hb_blob_destroy(rawblob);

  return 0;
}