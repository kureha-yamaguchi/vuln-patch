#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hb-fuzzer.hh"
#include "hb-subset.h"
#include "hb-ot.h"

/*
 * H2: drive OT::SingleSubstFormat::closure coverage iteration via the public
 * API hb_ot_layout_lookups_substitute_closure (and its per-lookup sibling
 * hb_ot_layout_lookup_substitute_closure). These walk gsub.get_lookup(i).closure(),
 * which iterates (this+coverage) reading RangeRecord/glyphArray BEInt<unsigned short>
 * fields with the table-declared count, without re-validating against the blob.
 *
 * The recorded PoC's (data,size) are passed verbatim to hb_blob_create / hb_face_create
 * exactly as the reference harness does, keeping the bytes-to-API mapping intact.
 */

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Build a seed glyph set, partly from carved fuzz bytes so libFuzzer can
     vary which glyphs are "active" when closure walks the coverage. */
  hb_set_t *seed = hb_set_create ();

  /* Fixed small glyphs to establish an anchor. */
  for (hb_codepoint_t g = 0; g < 8; g++)
    hb_set_add (seed, g);

  /* Carve some extra glyph ids from the fuzz bytes (do not clamp them). */
  size_t off = 0;
  while (off + 2 <= size && off < 64)
  {
    hb_codepoint_t g = (hb_codepoint_t) ((data[off] << 8) | data[off + 1]);
    hb_set_add (seed, g);
    off += 2;
  }

  /* --- Route A: close over ALL GSUB lookups (lookups == nullptr path). --- */
  {
    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, nullptr, glyphs);
    hb_set_destroy (glyphs);
  }

  /* --- Route B: collect the GSUB lookups and close over that explicit set. --- */
  {
    hb_set_t *lookups = hb_set_create ();
    hb_ot_layout_collect_lookups (face, HB_OT_TAG_GSUB,
                                  nullptr, nullptr, nullptr, lookups);

    hb_set_t *glyphs = hb_set_create ();
    hb_set_union (glyphs, seed);
    hb_ot_layout_lookups_substitute_closure (face, lookups, glyphs);
    hb_set_destroy (glyphs);

    /* --- Route C: per-lookup sibling entry point, exercising each lookup
       index individually through hb_ot_layout_lookup_substitute_closure. --- */
    hb_codepoint_t lookup_index = HB_SET_VALUE_INVALID;
    unsigned guard = 0;
    while (hb_set_next (lookups, &lookup_index) && guard++ < 4096)
    {
      hb_set_t *g = hb_set_create ();
      hb_set_union (g, seed);
      hb_ot_layout_lookup_substitute_closure (face, lookup_index, g);
      hb_set_destroy (g);
    }

    hb_set_destroy (lookups);
  }

  /* --- Route D: also drive a GSUB index derived from fuzz bytes directly,
     so a lie-counted lookup list is exercised even if collect_lookups
     filtered it out. --- */
  if (size >= 2)
  {
    hb_codepoint_t li = (hb_codepoint_t) ((data[0] << 8) | data[1]);
    hb_set_t *g = hb_set_create ();
    hb_set_union (g, seed);
    hb_ot_layout_lookup_substitute_closure (face, li, g);
    hb_set_destroy (g);
  }

  hb_set_destroy (seed);
  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}