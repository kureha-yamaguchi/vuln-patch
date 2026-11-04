#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H4: OT::intersected_coverage_glyphs for CoverageFormat1 (glyph array).
 *
 * Route: build (in the harness) a GSUB table that contains a ContextFormat3
 * subtable whose Coverage offset points at a Format1 Coverage whose glyphCount
 * is larger than the table extent, then drive GSUB closure through the public
 * shaping-closure entry point hb_ot_shape_glyphs_closure (a route NOT used by
 * the accepted subset harness, and which avoids the hb_subset done-lookups
 * teardown SEGV path).
 *
 * The fuzzer owns: coverageFormat (forced to 1 here but spliced from bytes for
 * exploration), glyphCount and the glyph array, LookupRecord.sequenceIndex and
 * lookupListIndex, and inputCount.
 *
 * We also drive the anchor PoC straight through to the raw font blob so that the
 * recorded PoC remains a valid seed: it is passed byte-for-byte to hb_face_create,
 * same mapping as the reference harness.
 */

static void
append_u16 (unsigned char *buf, unsigned &o, unsigned v)
{
  buf[o++] = (unsigned char) ((v >> 8) & 0xFF);
  buf[o++] = (unsigned char) (v & 0xFF);
}

static void
append_u32 (unsigned char *buf, unsigned &o, unsigned v)
{
  buf[o++] = (unsigned char) ((v >> 24) & 0xFF);
  buf[o++] = (unsigned char) ((v >> 16) & 0xFF);
  buf[o++] = (unsigned char) ((v >> 8) & 0xFF);
  buf[o++] = (unsigned char) (v & 0xFF);
}

/* Build a single-table font (sfnt) wrapping a GSUB table blob. */
static hb_blob_t *
build_font_with_gsub (const unsigned char *gsub, unsigned gsub_len)
{
  unsigned cap = 12 + 16 + gsub_len + 16;
  unsigned char *buf = (unsigned char *) malloc (cap);
  if (!buf) return nullptr;
  unsigned o = 0;

  /* sfnt header: version, numTables=1, searchRange, entrySelector, rangeShift */
  append_u32 (buf, o, 0x00010000);
  append_u16 (buf, o, 1);
  append_u16 (buf, o, 16);
  append_u16 (buf, o, 0);
  append_u16 (buf, o, 0);

  unsigned table_record_off = o;
  /* table directory entry for GSUB */
  buf[o++] = 'G'; buf[o++] = 'S'; buf[o++] = 'U'; buf[o++] = 'B';
  append_u32 (buf, o, 0); /* checksum */
  unsigned off_pos = o;
  append_u32 (buf, o, 0); /* offset placeholder */
  append_u32 (buf, o, gsub_len);

  (void) table_record_off;

  unsigned gsub_off = o;
  memcpy (buf + o, gsub, gsub_len);
  o += gsub_len;

  /* patch the offset */
  buf[off_pos + 0] = (unsigned char) ((gsub_off >> 24) & 0xFF);
  buf[off_pos + 1] = (unsigned char) ((gsub_off >> 16) & 0xFF);
  buf[off_pos + 2] = (unsigned char) ((gsub_off >> 8) & 0xFF);
  buf[off_pos + 3] = (unsigned char) (gsub_off & 0xFF);

  hb_blob_t *blob = hb_blob_create ((const char *) buf, o,
				    HB_MEMORY_MODE_DUPLICATE, nullptr, nullptr);
  free (buf);
  return blob;
}

/*
 * Build a GSUB table with:
 *   - ScriptList (empty), FeatureList (empty), LookupList with one lookup.
 *   - Lookup type 5 (Context), ContextFormat3 subtable.
 *   - Format3 glyphCount = inputCount, one coverage offset -> CoverageFormat1
 *     with an inflated glyphCount so intersected_coverage_glyphs reads OOB.
 *   - LookupRecord with fuzzer-controlled sequenceIndex / lookupListIndex.
 */
static hb_blob_t *
build_gsub (const uint8_t *data, size_t size)
{
  /* carve control fields */
  unsigned p = 0;
  auto g8 = [&](unsigned def) -> unsigned {
    if (p < size) return data[p++];
    return def;
  };
  auto g16 = [&](unsigned def) -> unsigned {
    unsigned hi = (p < size) ? data[p++] : ((def >> 8) & 0xFF);
    unsigned lo = (p < size) ? data[p++] : (def & 0xFF);
    return (hi << 8) | lo;
  };

  unsigned cov_format = g8 (1);            /* fuzzer owns coverage format */
  unsigned input_count = g16 (1);          /* fuzzer owns Format3 glyphCount */
  if (input_count == 0) input_count = 1;
  if (input_count > 64) input_count = 64;  /* keep buffer small */
  unsigned glyph_count = g16 (0xFFFF);     /* inflated coverage glyph count */
  unsigned seq_index = g16 (0);            /* fuzzer owns sequenceIndex */
  unsigned lookup_list_index = g16 (0);    /* fuzzer owns lookupListIndex */

  unsigned cap = 4096;
  unsigned char *buf = (unsigned char *) malloc (cap);
  if (!buf) return nullptr;
  memset (buf, 0, cap);
  unsigned o = 0;

  /* GSUB header 1.0: ScriptList, FeatureList, LookupList offsets */
  append_u16 (buf, o, 1); /* majorVersion */
  append_u16 (buf, o, 0); /* minorVersion */
  unsigned script_off_pos = o; append_u16 (buf, o, 0);
  unsigned feature_off_pos = o; append_u16 (buf, o, 0);
  unsigned lookup_off_pos = o; append_u16 (buf, o, 0);

  /* ScriptList (empty) */
  unsigned script_off = o;
  append_u16 (buf, o, 0); /* scriptCount */

  /* FeatureList (empty) */
  unsigned feature_off = o;
  append_u16 (buf, o, 0); /* featureCount */

  /* LookupList with one lookup */
  unsigned lookup_list_off = o;
  append_u16 (buf, o, 1); /* lookupCount */
  unsigned lookup_off_entry_pos = o;
  append_u16 (buf, o, 0); /* lookup offset placeholder */

  /* Lookup table */
  unsigned lookup_off = o;
  append_u16 (buf, o, 5); /* lookupType = Context */
  append_u16 (buf, o, 0); /* lookupFlag */
  append_u16 (buf, o, 1); /* subTableCount */
  unsigned subtable_off_pos = o;
  append_u16 (buf, o, 0); /* subtable offset placeholder */

  /* ContextFormat3 subtable */
  unsigned subtable_off = o;
  append_u16 (buf, o, 3);            /* format = 3 */
  append_u16 (buf, o, input_count);  /* glyphCount */
  append_u16 (buf, o, 1);            /* lookupCount (recordCount) */

  /* coverageOffsets[glyphCount]: all point to the same CoverageFormat1 */
  unsigned cov_off_array_pos = o;
  for (unsigned i = 0; i < input_count; i++)
    append_u16 (buf, o, 0); /* placeholder, patched below */

  /* substLookupRecords[1] */
  append_u16 (buf, o, seq_index);         /* sequenceIndex */
  append_u16 (buf, o, lookup_list_index); /* lookupListIndex */

  /* Coverage table (relative to subtable start) */
  unsigned cov_off = o;
  append_u16 (buf, o, cov_format);  /* coverageFormat (fuzzer-owned) */
  append_u16 (buf, o, glyph_count); /* glyphCount / rangeCount (inflated) */
  /* Emit only a couple of actual entries so the declared count exceeds extent. */
  append_u16 (buf, o, 1);
  append_u16 (buf, o, 2);
  if (cov_format == 2)
  {
    /* RangeRecord second record partial to push reads OOB */
    append_u16 (buf, o, 3);
  }

  if (o > cap) { free (buf); return nullptr; }

  /* patch top-level offsets */
  buf[script_off_pos + 0] = (script_off >> 8) & 0xFF; buf[script_off_pos + 1] = script_off & 0xFF;
  buf[feature_off_pos + 0] = (feature_off >> 8) & 0xFF; buf[feature_off_pos + 1] = feature_off & 0xFF;
  buf[lookup_off_pos + 0] = (lookup_list_off >> 8) & 0xFF; buf[lookup_off_pos + 1] = lookup_list_off & 0xFF;

  /* patch lookup offset (relative to lookup list) */
  unsigned rel_lookup = lookup_off - lookup_list_off;
  buf[lookup_off_entry_pos + 0] = (rel_lookup >> 8) & 0xFF;
  buf[lookup_off_entry_pos + 1] = rel_lookup & 0xFF;

  /* patch subtable offset (relative to lookup table) */
  unsigned rel_subtable = subtable_off - lookup_off;
  buf[subtable_off_pos + 0] = (rel_subtable >> 8) & 0xFF;
  buf[subtable_off_pos + 1] = rel_subtable & 0xFF;

  /* patch coverage offsets (relative to subtable start) */
  unsigned rel_cov = cov_off - subtable_off;
  for (unsigned i = 0; i < input_count; i++)
  {
    unsigned pos = cov_off_array_pos + i * 2;
    buf[pos + 0] = (rel_cov >> 8) & 0xFF;
    buf[pos + 1] = rel_cov & 0xFF;
  }

  unsigned char *gsub = buf;
  unsigned gsub_len = o;

  hb_blob_t *font = build_font_with_gsub (gsub, gsub_len);
  free (buf);
  return font;
}

static void
drive_shape_closure (hb_face_t *face, const uint8_t *data, size_t size)
{
  hb_font_t *font = hb_font_create (face);
  if (!font) return;

  hb_buffer_t *buffer = hb_buffer_create ();
  if (!buffer || !hb_buffer_allocation_successful (buffer))
  {
    if (buffer) hb_buffer_destroy (buffer);
    hb_font_destroy (font);
    return;
  }

  /* seed the buffer with some glyph-ish codepoints carved from the tail */
  hb_codepoint_t text[16];
  for (unsigned i = 0; i < 16; i++)
  {
    unsigned idx = (unsigned) (size >= 16 ? size - 16 + i : (i % (size ? size : 1)));
    unsigned v = size ? data[idx % size] : (unsigned) i;
    text[i] = (hb_codepoint_t) ('A' + (v & 0x3F));
  }
  hb_buffer_add_utf32 (buffer, text, 16, 0, 16);
  hb_buffer_guess_segment_properties (buffer);

  hb_set_t *glyphs = hb_set_create ();
  if (glyphs && hb_set_allocation_successful (glyphs))
  {
    /* drive GSUB closure through the shaping-closure entry point */
    hb_ot_shape_glyphs_closure (font, buffer, nullptr, 0, glyphs);
  }
  if (glyphs) hb_set_destroy (glyphs);

  hb_buffer_destroy (buffer);
  hb_font_destroy (font);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  if (size < 4) return 0;

  /* ---- Route 1: synthetic GSUB with a CoverageFormat1 whose glyphCount is
   * larger than the table extent, driven through hb_ot_shape_glyphs_closure. */
  hb_blob_t *synth = build_gsub (data, size);
  if (synth)
  {
    hb_face_t *sface = hb_face_create (synth, 0);
    if (sface)
    {
      drive_shape_closure (sface, data, size);
      hb_face_destroy (sface);
    }
    hb_blob_destroy (synth);
  }

  /* ---- Route 2 (anchor): keep the PoC a valid seed — feed the raw bytes to a
   * face exactly as the reference harness does, and drive the closure path
   * through the GSUB lookups-substitute-closure public entry point (NOT the
   * subset teardown path that produced the unrelated SEGV). */
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);
  if (face)
  {
    hb_set_t *lookups = hb_set_create ();
    if (lookups && hb_set_allocation_successful (lookups))
    {
      hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
				    nullptr, nullptr, nullptr, lookups);

      hb_set_t *out = hb_set_create ();
      if (out && hb_set_allocation_successful (out))
      {
        /* seed with glyph ids from the input */
        for (unsigned i = 0; i + 1 < size && i < 32; i += 2)
          hb_set_add (out, (hb_codepoint_t) ((data[i] << 8) | data[i + 1]));

        hb_ot_layout_lookups_substitute_closure (face, lookups, out);
      }
      if (out) hb_set_destroy (out);
    }
    if (lookups) hb_set_destroy (lookups);

    hb_face_destroy (face);
  }
  hb_blob_destroy (blob);

  return 0;
}