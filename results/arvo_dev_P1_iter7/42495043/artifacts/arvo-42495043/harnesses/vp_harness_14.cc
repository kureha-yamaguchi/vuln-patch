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

/* Helpers to emit big-endian font data. */
static void put16 (std::vector<uint8_t> &v, unsigned off, uint16_t val)
{
  if (off + 2 > v.size ()) v.resize (off + 2, 0);
  v[off]     = (uint8_t) (val >> 8);
  v[off + 1] = (uint8_t) (val & 0xFF);
}
static void put32 (std::vector<uint8_t> &v, unsigned off, uint32_t val)
{
  if (off + 4 > v.size ()) v.resize (off + 4, 0);
  v[off]     = (uint8_t) (val >> 24);
  v[off + 1] = (uint8_t) (val >> 16);
  v[off + 2] = (uint8_t) (val >> 8);
  v[off + 3] = (uint8_t) (val & 0xFF);
}
static void app16 (std::vector<uint8_t> &v, uint16_t val)
{
  v.push_back ((uint8_t) (val >> 8));
  v.push_back ((uint8_t) (val & 0xFF));
}

/*
 * Build a minimal sfnt that contains a GSUB table with a SingleSubst
 * (lookup type 1) subtable whose Coverage is attacker-controlled and may
 * be truncated.  The whole GSUB blob is intentionally kept short so that
 * CoverageFormat2 rangeCount / RangeRecord entries (or CoverageFormat1
 * glyphArray) run off the sanitized blob end -- the same unbounded-array
 * assumption as the reported RangeRecord::intersects crash, but reached
 * through SingleSubst::closure rather than ContextFormat3.
 *
 * Fuzz bytes drive: coverage format, count, and the raw coverage body.
 */
static std::vector<uint8_t>
build_gsub_font (const uint8_t *data, size_t size)
{
  /* Carve controlling fields from the fuzz bytes. */
  uint16_t cov_format = 2;
  uint16_t cov_count  = 0;
  uint16_t delta_gid  = 1;
  const uint8_t *body = data;
  size_t body_len = size;

  if (size >= 6)
  {
    cov_format = (uint16_t) ((data[0] << 8) | data[1]);
    cov_count  = (uint16_t) ((data[2] << 8) | data[3]);
    delta_gid  = (uint16_t) ((data[4] << 8) | data[5]);
    body = data + 6;
    body_len = size - 6;
  }

  /* ---- Build the GSUB table ---- */
  std::vector<uint8_t> gsub;

  /* GSUB header (v1.0): ScriptList, FeatureList, LookupList offsets. */
  put16 (gsub, 0, 1);   /* majorVersion */
  put16 (gsub, 2, 0);   /* minorVersion */
  unsigned off_script  = 10;
  unsigned off_feature = 0;  /* fill later */
  unsigned off_lookup  = 0;  /* fill later */

  /* ScriptList: 1 script, DFLT, with a default langsys referencing feature 0. */
  unsigned p = off_script;
  put16 (gsub, p + 0, 1);              /* scriptCount */
  gsub.resize (p + 2 + 6, 0);
  gsub[p + 2] = 'D'; gsub[p + 3] = 'F'; gsub[p + 4] = 'L'; gsub[p + 5] = 'T';
  unsigned script_rec_off = p + 6;    /* offset to Script table from ScriptList */
  unsigned script_tbl = p + 8;
  put16 (gsub, script_rec_off, (uint16_t) (script_tbl - off_script));

  /* Script table */
  unsigned sp = script_tbl;
  unsigned default_langsys = sp + 4;
  put16 (gsub, sp + 0, (uint16_t) (default_langsys - script_tbl)); /* defaultLangSys */
  put16 (gsub, sp + 2, 0);                                         /* langSysCount */

  /* LangSys table */
  unsigned lp = default_langsys;
  put16 (gsub, lp + 0, 0xFFFF); /* lookupOrderOffset (NULL) */
  put16 (gsub, lp + 2, 0);      /* requiredFeatureIndex */
  put16 (gsub, lp + 4, 1);      /* featureIndexCount */
  put16 (gsub, lp + 6, 0);      /* featureIndices[0] = 0 */
  unsigned after_script = lp + 8;

  /* FeatureList */
  off_feature = after_script;
  unsigned fp = off_feature;
  put16 (gsub, fp + 0, 1);                 /* featureCount */
  gsub.resize (fp + 2 + 6, 0);
  gsub[fp + 2] = 't'; gsub[fp + 3] = 'e'; gsub[fp + 4] = 's'; gsub[fp + 5] = 't';
  unsigned feat_rec_off = fp + 6;
  unsigned feat_tbl = fp + 8;
  put16 (gsub, feat_rec_off, (uint16_t) (feat_tbl - off_feature)); /* feature offset */

  unsigned ftp = feat_tbl;
  put16 (gsub, ftp + 0, 0); /* featureParams */
  put16 (gsub, ftp + 2, 1); /* lookupIndexCount */
  put16 (gsub, ftp + 4, 0); /* lookupListIndices[0] = 0 */
  unsigned after_feature = ftp + 6;

  /* LookupList */
  off_lookup = after_feature;
  unsigned llp = off_lookup;
  put16 (gsub, llp + 0, 1); /* lookupCount */
  unsigned lookup_off_slot = llp + 2;
  unsigned lookup_tbl = llp + 4;
  put16 (gsub, lookup_off_slot, (uint16_t) (lookup_tbl - off_lookup)); /* lookup[0] offset */

  /* Lookup table: type 1 (SingleSubst), 1 subtable */
  unsigned ltp = lookup_tbl;
  put16 (gsub, ltp + 0, 1); /* lookupType = SingleSubst */
  put16 (gsub, ltp + 2, 0); /* lookupFlag */
  put16 (gsub, ltp + 4, 1); /* subTableCount */
  unsigned subtbl_off_slot = ltp + 6;
  unsigned subtbl = ltp + 8;
  put16 (gsub, subtbl_off_slot, (uint16_t) (subtbl - lookup_tbl)); /* subtable offset */

  /* SingleSubstFormat1: format, coverageOffset, deltaGlyphID.
   * We use Format1 so the fuzzer owns deltaGlyphID and the coverage body
   * is appended right after -- a truncated coverage overruns in closure(). */
  unsigned sstp = subtbl;
  put16 (gsub, sstp + 0, 1);         /* substFormat = 1 */
  unsigned cov_off_slot = sstp + 2;
  put16 (gsub, sstp + 4, delta_gid); /* deltaGlyphID */
  unsigned coverage = sstp + 6;
  put16 (gsub, cov_off_slot, (uint16_t) (coverage - subtbl)); /* coverageOffset */

  /* Coverage table -- attacker controlled. */
  unsigned cp = coverage;
  put16 (gsub, cp + 0, cov_format); /* coverageFormat (raw from fuzzer) */
  put16 (gsub, cp + 2, cov_count);  /* glyphCount / rangeCount (raw) */
  unsigned cov_body = cp + 4;

  /* Splice raw fuzz body in as the coverage array, capped so the blob
   * stays short and the trusted count can run past the end. */
  size_t splice = body_len;
  if (splice > 64) splice = 64; /* keep it small & fast, deliberately short */
  gsub.resize (cov_body + splice, 0);
  if (splice)
    memcpy (&gsub[cov_body], body, splice);

  /* ---- Wrap GSUB in an sfnt ---- */
  const uint16_t num_tables = 1;
  std::vector<uint8_t> font;
  font.resize (12 + 16 * num_tables, 0);
  put32 (font, 0, 0x00010000); /* sfnt version */
  put16 (font, 4, num_tables);
  put16 (font, 6, 16);         /* searchRange (approx) */
  put16 (font, 8, 0);          /* entrySelector */
  put16 (font, 10, 0);         /* rangeShift */

  unsigned rec = 12;
  unsigned table_data_off = 12 + 16 * num_tables;
  font[rec + 0] = 'G'; font[rec + 1] = 'S'; font[rec + 2] = 'U'; font[rec + 3] = 'B';
  put32 (font, rec + 4, 0);                        /* checksum */
  put32 (font, rec + 8, table_data_off);           /* offset */
  put32 (font, rec + 12, (uint32_t) gsub.size ()); /* length */

  font.insert (font.end (), gsub.begin (), gsub.end ());
  return font;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 2) return 0;

  std::vector<uint8_t> font = build_gsub_font (data, size);

  hb_blob_t *blob = hb_blob_create ((const char *) font.data (),
				    (unsigned) font.size (),
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* ---- NEW ROUTE: shaping-side closure entry point ----
   * hb_ot_shape_glyphs_closure drives hb_ot_layout_lookups_substitute_closure
   * (which walks every GSUB lookup and calls closure()) from the shaping side
   * rather than from subset.  A malformed SingleSubst coverage overruns the
   * same RangeRecord/glyphArray reads reached by the reported crash, but
   * through SubstLookup::closure invoked by shaping. */
  {
    hb_font_t *font_obj = hb_font_create (face);
    hb_buffer_t *buffer = hb_buffer_create ();

    /* Seed the buffer with some glyphs so the closure has active glyphs. */
    for (hb_codepoint_t c = 'A'; c <= 'Z'; c++)
      hb_buffer_add (buffer, c, 0);
    hb_buffer_set_content_type (buffer, HB_BUFFER_CONTENT_TYPE_UNICODE);
    hb_buffer_set_direction (buffer, HB_DIRECTION_LTR);
    hb_buffer_set_script (buffer, HB_SCRIPT_LATIN);
    hb_buffer_set_language (buffer, hb_language_get_default ());

    hb_set_t *glyphs = hb_set_create ();
    for (hb_codepoint_t g = 0; g < 32; g++)
      hb_set_add (glyphs, g);

    hb_ot_shape_glyphs_closure (font_obj, buffer, nullptr, 0, glyphs);

    hb_set_destroy (glyphs);
    hb_buffer_destroy (buffer);
    hb_font_destroy (font_obj);
  }

  /* ---- Direct lookup-level closure, a second distinct entry ----
   * hb_ot_layout_lookup_substitute_closure dispatches SubstLookup::closure
   * for a single lookup index, trusting the coverage array length. */
  {
    unsigned n = hb_ot_layout_table_get_lookup_count (face, HB_OT_TAG_GSUB);
    for (unsigned i = 0; i < n && i < 4; i++)
    {
      hb_set_t *out = hb_set_create ();
      for (hb_codepoint_t g = 0; g < 32; g++)
	hb_set_add (out, g);
      hb_ot_layout_lookup_substitute_closure (face, i, out);
      hb_set_destroy (out);
    }
  }

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}