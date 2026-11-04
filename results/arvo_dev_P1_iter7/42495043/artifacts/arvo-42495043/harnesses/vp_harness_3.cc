#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: drive the GSUB closure machinery through the public subset API,
 * but focus the carved-in font on a GSUB SingleSubst (lookup type 1) subtable
 * whose Coverage subtable is attacker-controlled (rangeCount / RangeRecord
 * entries carved straight from the fuzz bytes). The subset plan's GSUB closure
 * reaches hb_ot_layout_lookups_substitute_closure -> SingleSubst::closure,
 * which iterates (this+coverage) over the Coverage table, dereferencing the
 * same RangeRecord/glyphArray entries that the Context closure path does.
 *
 * We build a minimal but valid-enough sfnt container in the harness so the
 * fuzzer starts inside the SingleSubst/Coverage dialect, and splice the fuzz
 * bytes into the Coverage fields that matter. We deliberately avoid driving
 * the langsys/feature pruning stage (which has an unrelated null-set bug) by
 * only requesting layout closure and keeping the GSUB feature/script lists
 * empty so prune_langsys has nothing to walk.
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

/* Append bytes, growing a simple buffer. */
struct Buf {
  uint8_t *data;
  size_t   len;
  size_t   cap;
};

static void buf_init (Buf *b) { b->data = nullptr; b->len = 0; b->cap = 0; }
static void buf_free (Buf *b) { free (b->data); b->data = nullptr; b->len = 0; b->cap = 0; }

static void buf_reserve (Buf *b, size_t extra)
{
  if (b->len + extra <= b->cap) return;
  size_t ncap = b->cap ? b->cap * 2 : 256;
  while (ncap < b->len + extra) ncap *= 2;
  uint8_t *nd = (uint8_t *) realloc (b->data, ncap);
  if (!nd) return;
  b->data = nd;
  b->cap = ncap;
}

static void buf_u8 (Buf *b, uint8_t v)
{
  buf_reserve (b, 1);
  if (b->cap >= b->len + 1) b->data[b->len++] = v;
}

static void buf_bytes (Buf *b, const uint8_t *p, size_t n)
{
  buf_reserve (b, n);
  if (b->cap >= b->len + n) { memcpy (b->data + b->len, p, n); b->len += n; }
}

/*
 * Build a GSUB table containing one LookupList with a single SingleSubst
 * (lookup type 1) subtable. The ScriptList and FeatureList are present but
 * empty (zero records), so the pruning stages have nothing to dereference.
 *
 * Coverage fields (format, count, entries) are carved from the fuzz bytes.
 */
static void build_gsub (Buf *gsub, const uint8_t *data, size_t size)
{
  /* GSUB header: Version 1.0, offsets to ScriptList/FeatureList/LookupList. */
  /* Header is 10 bytes. */
  /* ScriptList at 10: count = 0 -> 2 bytes. */
  /* FeatureList at 12: count = 0 -> 2 bytes. */
  /* LookupList at 14. */

  uint16_t scriptListOff = 10;
  uint16_t featureListOff = 12;
  uint16_t lookupListOff = 14;

  /* header (10) + scriptCount(2) + featureCount(2) */
  buf_u8 (gsub, 0); buf_u8 (gsub, 1); /* major */
  buf_u8 (gsub, 0); buf_u8 (gsub, 0); /* minor */
  { uint8_t t[2]; be16 (t, scriptListOff); buf_bytes (gsub, t, 2); }
  { uint8_t t[2]; be16 (t, featureListOff); buf_bytes (gsub, t, 2); }
  { uint8_t t[2]; be16 (t, lookupListOff); buf_bytes (gsub, t, 2); }

  /* ScriptList: scriptCount = 0 */
  { uint8_t t[2]; be16 (t, 0); buf_bytes (gsub, t, 2); }
  /* FeatureList: featureCount = 0 */
  { uint8_t t[2]; be16 (t, 0); buf_bytes (gsub, t, 2); }

  /* LookupList at offset 14. */
  size_t lookupListBase = gsub->len; /* should be 14 */
  /* lookupCount = 1 */
  { uint8_t t[2]; be16 (t, 1); buf_bytes (gsub, t, 2); }
  /* lookupOffset[0] placeholder */
  size_t lookupOffsetPos = gsub->len;
  { uint8_t t[2]; be16 (t, 0); buf_bytes (gsub, t, 2); }

  /* Lookup table. */
  size_t lookupBase = gsub->len;
  /* Patch lookupOffset[0] = lookupBase - lookupListBase */
  be16 (gsub->data + lookupOffsetPos, (uint16_t) (lookupBase - lookupListBase));

  /* Lookup: lookupType = 1 (SingleSubst), lookupFlag = 0, subTableCount = 1 */
  { uint8_t t[2]; be16 (t, 1); buf_bytes (gsub, t, 2); } /* type */
  { uint8_t t[2]; be16 (t, 0); buf_bytes (gsub, t, 2); } /* flag */
  { uint8_t t[2]; be16 (t, 1); buf_bytes (gsub, t, 2); } /* subTableCount */
  size_t subOffPos = gsub->len;
  { uint8_t t[2]; be16 (t, 0); buf_bytes (gsub, t, 2); } /* subtable offset placeholder */

  /* SingleSubst subtable. */
  size_t subBase = gsub->len;
  be16 (gsub->data + subOffPos, (uint16_t) (subBase - lookupBase));

  /*
   * Use SingleSubstFormat1: substFormat=1, coverageOffset, deltaGlyphID.
   * The coverage offset is relative to the subtable start.
   */
  { uint8_t t[2]; be16 (t, 1); buf_bytes (gsub, t, 2); } /* substFormat = 1 */
  size_t covOffPos = gsub->len;
  { uint8_t t[2]; be16 (t, 0); buf_bytes (gsub, t, 2); } /* coverageOffset placeholder */
  /* deltaGlyphID: carve from fuzz bytes if available */
  uint16_t delta = 1;
  if (size >= 2) delta = (uint16_t) ((data[0] << 8) | data[1]);
  { uint8_t t[2]; be16 (t, delta); buf_bytes (gsub, t, 2); }

  /* Coverage subtable, attacker-controlled. */
  size_t covBase = gsub->len;
  be16 (gsub->data + covOffPos, (uint16_t) (covBase - subBase));

  /* Carve coverage format and count/entries from the remaining fuzz bytes. */
  size_t p = 2; /* consumed 2 bytes for delta carving */
  uint8_t covFmtByte = (p < size) ? data[p++] : 2;
  uint16_t covFormat = (covFmtByte & 1) ? 1 : 2; /* allow both 1 and 2 */

  /* rangeCount / glyphCount carved directly - do NOT clamp; let it overrun. */
  uint16_t count = 0;
  if (p + 1 < size) { count = (uint16_t) ((data[p] << 8) | data[p + 1]); p += 2; }
  else if (p < size) { count = data[p++]; }

  { uint8_t t[2]; be16 (t, covFormat); buf_bytes (gsub, t, 2); }
  { uint8_t t[2]; be16 (t, count); buf_bytes (gsub, t, 2); }

  if (covFormat == 1)
  {
    /* CoverageFormat1: glyphArray[count], each a uint16. We emit only the
     * entries the remaining fuzz bytes allow, so the declared count can far
     * exceed what's actually present -> drives the unbounded-array read. */
    size_t remain = (p < size) ? (size - p) : 0;
    size_t emit = remain / 2;
    /* cap physical emission so container stays small/fast */
    if (emit > 512) emit = 512;
    for (size_t i = 0; i < emit; i++)
    {
      uint16_t g = (uint16_t) ((data[p] << 8) | data[p + 1]);
      p += 2;
      { uint8_t t[2]; be16 (t, g); buf_bytes (gsub, t, 2); }
    }
  }
  else
  {
    /* CoverageFormat2: RangeRecord[count] = { first(u16), last(u16), value(u16) } */
    size_t remain = (p < size) ? (size - p) : 0;
    size_t emit = remain / 6;
    if (emit > 256) emit = 256;
    for (size_t i = 0; i < emit; i++)
    {
      uint16_t first = (uint16_t) ((data[p] << 8) | data[p + 1]);
      uint16_t last  = (uint16_t) ((data[p + 2] << 8) | data[p + 3]);
      uint16_t value = (uint16_t) ((data[p + 4] << 8) | data[p + 5]);
      p += 6;
      { uint8_t t[2]; be16 (t, first); buf_bytes (gsub, t, 2); }
      { uint8_t t[2]; be16 (t, last);  buf_bytes (gsub, t, 2); }
      { uint8_t t[2]; be16 (t, value); buf_bytes (gsub, t, 2); }
    }
  }
}

/* Wrap a single GSUB table into a minimal sfnt. */
static uint8_t *build_font (const uint8_t *data, size_t size, size_t *out_len)
{
  Buf gsub; buf_init (&gsub);
  build_gsub (&gsub, data, size);
  if (!gsub.data) { buf_free (&gsub); return nullptr; }

  const uint16_t numTables = 1;
  const size_t headerSize = 12;
  const size_t recordSize = 16;
  const size_t tableDirSize = headerSize + numTables * recordSize;

  /* Pad GSUB to 4-byte boundary. */
  size_t gsubLen = gsub.len;
  size_t gsubPad = (4 - (gsubLen & 3)) & 3;

  size_t total = tableDirSize + gsubLen + gsubPad;
  uint8_t *font = (uint8_t *) malloc (total);
  if (!font) { buf_free (&gsub); return nullptr; }
  memset (font, 0, total);

  /* sfnt header */
  be32 (font + 0, 0x00010000); /* version */
  be16 (font + 4, numTables);
  /* searchRange/entrySelector/rangeShift: leave as computed-ish, 0 is tolerated */
  uint16_t sr = 16; /* (2^floor(log2(numTables)))*16, numTables=1 -> 16 */
  be16 (font + 6, sr);
  be16 (font + 8, 0);
  be16 (font + 10, (uint16_t) (numTables * 16 - sr));

  size_t tableOff = tableDirSize;

  /* Table record for GSUB */
  uint8_t *rec = font + headerSize;
  rec[0] = 'G'; rec[1] = 'S'; rec[2] = 'U'; rec[3] = 'B';
  be32 (rec + 4, 0);                       /* checksum (ignored) */
  be32 (rec + 8, (uint32_t) tableOff);     /* offset */
  be32 (rec + 12, (uint32_t) gsubLen);     /* length */

  memcpy (font + tableOff, gsub.data, gsubLen);

  buf_free (&gsub);
  *out_len = total;
  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 4) return 0;

  /* see src/failing-alloc.c */
  extern unsigned int alloc_state;
  alloc_state = size;

  size_t font_len = 0;
  uint8_t *font = build_font (data, size, &font_len);
  if (!font) return 0;

  hb_blob_t *blob = hb_blob_create ((const char *) font, (unsigned) font_len,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (input)
  {
    /* Keep hints dropping default; retain layout so GSUB closure runs. */
    hb_subset_input_set_drop_hints (input, true);
    hb_subset_input_set_retain_gids (input, false);

    /* Ensure GSUB is NOT dropped so the closure path runs; drop GPOS/GDEF
     * (we didn't build them and want to avoid unrelated stages). */
    hb_set_del (hb_subset_input_drop_tables_set (input), HB_TAG ('G', 'S', 'U', 'B'));

    /* Request a handful of glyphs so the glyphset is non-empty and the GSUB
     * closure actually iterates. Derive from fuzz bytes for diversity. */
    hb_set_t *codepoints = hb_subset_input_unicode_set (input);
    for (unsigned i = 0; i < 8 && i < size; i++)
      hb_set_add (codepoints, (hb_codepoint_t) ('A' + (data[i] & 0x3f)));

    hb_face_t *result = hb_subset (face, input);
    hb_face_destroy (result);

    hb_subset_input_destroy (input);
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);
  free (font);

  return 0;
}