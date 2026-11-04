#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2 harness: OT::CoverageFormat2::intersected_coverage_glyphs
 *
 * Root cause: context closure / coverage intersection code trusts the
 * CoverageFormat2 RangeRecord count and reads RangeRecord first/last BEInt
 * fields through an offset computed from an attacker-controlled count,
 * without re-checking against the sanitized blob bounds.
 *
 * Route: hb_face_create(blob) then
 *        hb_ot_layout_lookups_substitute_closure(face, nullptr, glyphs)
 * which iterates every GSUB lookup's closure and hits Format2 coverage
 * intersection directly via the public hb-ot-layout API (through hb-ot.h).
 *
 * We feed the raw fuzz bytes to hb_face_create exactly like the reference
 * harness (no re-encoding, no length prefix), so the recorded PoC remains a
 * valid seed. We then prime a non-empty glyph set and run the closure.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Prime a non-empty glyph set.  Carve a few seed glyph ids from the fuzz
   * bytes so the fuzzer controls which glyphs enter the closure (which in turn
   * steers which coverage ranges get intersected), but always keep at least
   * glyph 0 so the set is never empty. */
  hb_set_t *glyphs = hb_set_create ();
  hb_set_add (glyphs, 0);

  /* Add a handful of fuzzer-controlled glyph ids. */
  {
    size_t n = size / 2;
    if (n > 32) n = 32;
    for (size_t i = 0; i < n; i++)
    {
      hb_codepoint_t g = (hb_codepoint_t) data[i * 2]
			| ((hb_codepoint_t) data[i * 2 + 1] << 8);
      hb_set_add (glyphs, g);
    }
  }

  /* Direct public entry point: iterate every GSUB lookup's closure
   * (nullptr => all lookups), driving the intersected_coverage_glyphs path. */
  hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);

  /* Also exercise the single-lookup entry point over a fuzzer-chosen index,
   * which reaches the same closure machinery through a different public call. */
  if (size >= 2)
  {
    unsigned lookup_index = (unsigned) data[0] | ((unsigned) data[1] << 8);
    hb_set_t *glyphs2 = hb_set_create ();
    hb_set_add (glyphs2, 0);
    {
      size_t n = size / 2;
      if (n > 16) n = 16;
      for (size_t i = 0; i < n; i++)
      {
	hb_codepoint_t g = (hb_codepoint_t) data[i * 2]
			  | ((hb_codepoint_t) data[i * 2 + 1] << 8);
	hb_set_add (glyphs2, g);
      }
    }
    hb_ot_layout_lookup_substitute_closure (face, lookup_index, glyphs2);
    hb_set_destroy (glyphs2);
  }

  hb_set_destroy (glyphs);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}