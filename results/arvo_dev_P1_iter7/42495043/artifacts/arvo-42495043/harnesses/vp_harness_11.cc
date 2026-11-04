#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/* Build a minimal sfnt carrying only a GSUB table whose single lookup
 * points at a CoverageFormat2 subtable with an attacker-controlled
 * rangeCount and RangeRecord entries. We then drive the COLLECTION path
 * (hb_ot_layout_collect_lookups / collect_features) rather than the
 * context-closure path, so RangeRecord::intersects / coverage walking is
 * reached through a different traversal than the recorded PoC.
 *
 * All multi-byte font fields are big-endian.
 */

static void put16 (uint8_t *p, unsigned v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32 (uint8_t *p, unsigned v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/* Build the GSUB table body. The fuzzer owns rangeCount and the RangeRecord
 * bytes (carved from the payload), deliberately not clamped so a rangeCount
 * larger than the backing bytes overruns the Coverage subtable. */
static unsigned
build_gsub (uint8_t *out, unsigned out_cap,
            const uint8_t *payload, unsigned payload_len,
            unsigned range_count_field)
{
  /* Layout of GSUB:
   *   GSUB header (10 bytes): version(4) scriptListOffset(2) featureListOffset(2) lookupListOffset(2)
   *   ScriptList
   *   FeatureList
   *   LookupList -> Lookup -> SubTable (ContextFormat1-ish) -> Coverage (Format2)
   *
   * To reach collect_lookups -> coverage walking we need valid script/feature
   * wiring so the lookup is discoverable, plus a lookup subtable whose
   * coverage is a malformed CoverageFormat2.
   */
  unsigned p = 0;
  if (out_cap < 400) return 0;

  /* --- GSUB header --- */
  unsigned gsub_start = 0;
  unsigned hdr = gsub_start;
  /* fill offsets later */
  p = gsub_start + 10;

  /* --- ScriptList --- */
  unsigned scriptListOff = p - gsub_start;
  put16 (out + p, 1); p += 2;            /* scriptCount = 1 */
  /* ScriptRecord: tag(4) offset(2) */
  memcpy (out + p, "DFLT", 4); p += 4;
  unsigned scriptRecOffPos = p;
  p += 2;                                 /* script offset placeholder */
  unsigned scriptOff = p - scriptListOff - gsub_start; /* relative to scriptList */
  put16 (out + scriptRecOffPos, scriptOff);
  /* Script table */
  unsigned scriptTbl = p;
  put16 (out + p, scriptTbl + 4 - scriptTbl); p += 2; /* defaultLangSys offset (rel to Script) = 4 */
  put16 (out + p, 0); p += 2;             /* langSysCount = 0 */
  /* LangSys table */
  put16 (out + p, 0xFFFF); p += 2;        /* lookupOrderOffset = NULL */
  put16 (out + p, 0); p += 2;             /* requiredFeatureIndex = 0 */
  put16 (out + p, 1); p += 2;             /* featureIndexCount = 1 */
  put16 (out + p, 0); p += 2;             /* featureIndex[0] = 0 */

  /* --- FeatureList --- */
  unsigned featureListOff = p - gsub_start;
  put16 (out + p, 1); p += 2;             /* featureCount = 1 */
  memcpy (out + p, "test", 4); p += 4;    /* feature tag */
  unsigned featRecOffPos = p;
  p += 2;                                 /* feature offset placeholder */
  unsigned featOff = p - featureListOff - gsub_start;
  put16 (out + featRecOffPos, featOff);
  /* Feature table */
  put16 (out + p, 0); p += 2;             /* featureParams = NULL */
  put16 (out + p, 1); p += 2;             /* lookupIndexCount = 1 */
  put16 (out + p, 0); p += 2;             /* lookupListIndex[0] = 0 */

  /* --- LookupList --- */
  unsigned lookupListOff = p - gsub_start;
  put16 (out + p, 1); p += 2;             /* lookupCount = 1 */
  unsigned lookupOffPos = p;
  p += 2;                                 /* lookup offset placeholder */
  unsigned lookupTbl = p;
  put16 (out + lookupOffPos, lookupTbl - lookupListOff - gsub_start);
  /* Lookup table */
  put16 (out + p, 2); p += 2;             /* lookupType = 2 (MultipleSubst) */
  put16 (out + p, 0); p += 2;             /* lookupFlag */
  put16 (out + p, 1); p += 2;             /* subTableCount = 1 */
  unsigned subOffPos = p;
  p += 2;                                 /* subtable offset placeholder */

  /* --- SubTable: use a simple SingleSubstFormat1 shell whose coverage is
   *     a malformed CoverageFormat2. The exact subst format is less important
   *     than having a coverage offset that collection/closure will walk. --- */
  unsigned subTbl = p;
  put16 (out + subOffPos, subTbl - lookupTbl);
  /* MultipleSubstFormat1: substFormat(2) coverage(2) sequenceCount(2) ... */
  put16 (out + p, 1); p += 2;             /* substFormat = 1 */
  unsigned covOffPos = p;
  p += 2;                                 /* coverage offset placeholder (rel to subTbl) */
  put16 (out + p, 0); p += 2;             /* sequenceCount = 0 */

  /* --- Coverage (Format 2) placed right after subtable --- */
  unsigned covTbl = p;
  put16 (out + covOffPos, covTbl - subTbl);
  put16 (out + p, 2); p += 2;             /* coverageFormat = 2 */
  /* rangeCount: ATTACKER CONTROLLED, deliberately unclamped */
  put16 (out + p, range_count_field & 0xFFFF); p += 2;

  /* RangeRecord entries filled from payload; we only emit a small number of
   * real bytes so that a large rangeCount overruns into / past the blob end.
   * Each RangeRecord is 6 bytes: startGlyphID(2) endGlyphID(2) startCoverageIndex(2). */
  unsigned emit_records = 2;              /* only back a couple of records */
  for (unsigned r = 0; r < emit_records; r++)
  {
    unsigned base = r * 6;
    unsigned first = 0, last = 0, cidx = 0;
    if (base + 2 <= payload_len) first = (payload[base] << 8) | payload[base + 1];
    if (base + 4 <= payload_len) last  = (payload[base + 2] << 8) | payload[base + 3];
    if (base + 6 <= payload_len) cidx  = (payload[base + 4] << 8) | payload[base + 5];
    if (p + 6 > out_cap) break;
    put16 (out + p, first); p += 2;
    put16 (out + p, last);  p += 2;
    put16 (out + p, cidx);  p += 2;
  }

  /* Now patch GSUB header offsets */
  put32 (out + hdr + 0, 0x00010000);      /* version 1.0 */
  put16 (out + hdr + 4, scriptListOff);
  put16 (out + hdr + 6, featureListOff);
  put16 (out + hdr + 8, lookupListOff);

  return p;
}

/* Assemble an sfnt with a single GSUB table. */
static hb_blob_t *
make_face_blob (const uint8_t *payload, unsigned payload_len,
                unsigned range_count_field)
{
  static uint8_t gsub[2048];
  unsigned gsub_len = build_gsub (gsub, sizeof (gsub), payload, payload_len, range_count_field);
  if (!gsub_len) return nullptr;

  const unsigned num_tables = 1;
  const unsigned sfnt_hdr = 12;
  const unsigned dir_sz = 16 * num_tables;
  unsigned table_off = sfnt_hdr + dir_sz;
  /* pad table to 4 */
  unsigned gsub_padded = (gsub_len + 3) & ~3u;

  unsigned total = table_off + gsub_padded;
  uint8_t *font = (uint8_t *) calloc (1, total);
  if (!font) return nullptr;

  /* sfnt header */
  put32 (font + 0, 0x00010000);           /* sfnt version */
  put16 (font + 4, num_tables);
  put16 (font + 6, 16);                   /* searchRange (dummy) */
  put16 (font + 8, 0);                    /* entrySelector */
  put16 (font + 10, 0);                   /* rangeShift */

  /* table directory entry for GSUB */
  uint8_t *dir = font + sfnt_hdr;
  memcpy (dir + 0, "GSUB", 4);
  put32 (dir + 4, 0);                     /* checksum (ignored) */
  put32 (dir + 8, table_off);
  put32 (dir + 12, gsub_len);

  memcpy (font + table_off, gsub, gsub_len);

  hb_blob_t *blob = hb_blob_create ((const char *) font, total,
                                    HB_MEMORY_MODE_WRITABLE, font, free);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4)
    return 0;

  /* Carve the controlling field: rangeCount for CoverageFormat2, taken
   * directly from the fuzz bytes and NOT clamped, so the fuzzer can drive
   * it far past the number of RangeRecord bytes actually backing it. */
  unsigned range_count_field = (data[0] << 8) | data[1];

  const uint8_t *payload = data + 2;
  unsigned payload_len = (unsigned) (size - 2);

  hb_blob_t *blob = make_face_blob (payload, payload_len, range_count_field);
  if (!blob)
    return 0;

  hb_face_t *face = hb_face_create (blob, 0);

  /* --- NEW ROUTE (H7): the COLLECTION path. ---
   * hb_ot_layout_collect_lookups / collect_features walk the GSUB feature &
   * lookup structures, which touches the Coverage subtable arrays through a
   * different traversal than the context-closure recurse path the PoC used.
   * These are public entry points not called by the accepted set as a
   * standalone route into this region. */
  hb_set_t *lookups = hb_set_create ();
  hb_ot_layout_collect_lookups (face,
                                HB_OT_TAG_GSUB,
                                nullptr, nullptr, nullptr,
                                lookups);

  hb_set_t *features = hb_set_create ();
  hb_ot_layout_collect_features (face,
                                 HB_OT_TAG_GSUB,
                                 nullptr, nullptr, nullptr,
                                 features);

  /* Drive the per-lookup substitute closure over the collected lookups: this
   * funnels into closure() and the Coverage walking helpers with the
   * malformed CoverageFormat2 from above, via hb_ot_layout_lookup_substitute_closure
   * (single-lookup public entry, distinct from the lookups-set variant). */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 1);
  hb_set_add (glyphs, 2);

  for (hb_codepoint_t li = HB_SET_VALUE_INVALID; hb_set_next (lookups, &li);)
    hb_ot_layout_lookup_substitute_closure (face, li, glyphs);

  hb_set_destroy (glyphs);
  hb_set_destroy (features);
  hb_set_destroy (lookups);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}