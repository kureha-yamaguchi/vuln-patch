#include "hb-fuzzer.hh"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "hb-subset.h"

/* H7: _populate_gids_to_retain -> _gpos_closure_lookups_features.
 *
 * Variant: GPOS context closure instead of GSUB. The root cause is that the
 * closure/intersection code trusts on-disk RangeRecord/array lengths without
 * re-validating them; GPOS Context/Coverage uses the identical intersects /
 * intersected_coverage helpers, so the overflow has a GPOS twin that a
 * GSUB-only fix would not harden.
 *
 * To reach that twin we must keep GPOS alive during subsetting while allowing
 * GSUB to be dropped, so closure flows through the GPOS branch of
 * _populate_gids_to_retain. We carve the drop-table selection out of the fuzz
 * bytes explicitly and give libFuzzer the full range, while passing the raw
 * (data,size) to hb_blob_create/hb_face_create exactly like the reference
 * harness so the recorded PoC remains a valid seed. */

static void
doSubset (hb_face_t *face,
	  const hb_codepoint_t text[],
	  int text_length,
	  bool drop_hints,
	  bool drop_gsub,
	  bool drop_gpos,
	  bool drop_gdef,
	  bool retain_gids)
{
  hb_subset_input_t *input = hb_subset_input_create_or_fail ();
  if (!input) return;

  hb_subset_input_set_drop_hints (input, drop_hints);
  hb_subset_input_set_retain_gids (input, retain_gids);

  hb_set_t *codepoints = hb_subset_input_unicode_set (input);
  for (int i = 0; i < text_length; i++)
    hb_set_add (codepoints, text[i]);

  /* Selectively keep/drop layout tables. By keeping GPOS while dropping GSUB
   * we steer _populate_gids_to_retain into the GPOS closure branch. */
  hb_set_t *drop_tables = hb_subset_input_drop_tables_set (input);
  if (drop_gsub) hb_set_add (drop_tables, HB_TAG ('G', 'S', 'U', 'B'));
  else           hb_set_del (drop_tables, HB_TAG ('G', 'S', 'U', 'B'));
  if (drop_gpos) hb_set_add (drop_tables, HB_TAG ('G', 'P', 'O', 'S'));
  else           hb_set_del (drop_tables, HB_TAG ('G', 'P', 'O', 'S'));
  if (drop_gdef) hb_set_add (drop_tables, HB_TAG ('G', 'D', 'E', 'F'));
  else           hb_set_del (drop_tables, HB_TAG ('G', 'D', 'E', 'F'));

  hb_face_t *result = hb_subset (face, input);

  {
    hb_blob_t *blob = hb_face_reference_blob (result);
    unsigned int length;
    const char *bdata = hb_blob_get_data (blob, &length);
    unsigned int bytes_count = 0;
    for (unsigned int i = 0; i < length; ++i)
      if (bdata[i]) ++bytes_count;
    assert (bytes_count || !length);
    hb_blob_destroy (blob);
  }

  hb_face_destroy (result);
  hb_subset_input_destroy (input);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  alloc_state = size; /* see src/failing-alloc.c */

  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
				    HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create (blob, 0);

  /* Carve a control byte from the front of the payload. libFuzzer owns every
   * bit of it; we never clamp these to "safe" combinations. The last trailing
   * byte (if present) is used so the front header bytes of a real font PoC are
   * left intact and the seed still parses. */
  uint8_t ctrl = size ? data[size - 1] : 0;

  bool drop_hints  = ctrl & (1u << 0);
  bool retain_gids = ctrl & (1u << 1);
  bool drop_gsub   = ctrl & (1u << 2);
  bool drop_gpos   = ctrl & (1u << 3);
  bool drop_gdef   = ctrl & (1u << 4);

  /* A spread of codepoints so cmap closure maps at least some gids into the
   * glyphset that GPOS closure then walks. */
  const hb_codepoint_t text[] =
      {
	'A', 'B', 'C', 'D', 'E', 'X', 'Y', 'Z', '1', '2',
	'3', '@', '_', '%', '&', ')', '*', '$', '!'
      };
  const int text_len = (int) (sizeof (text) / sizeof (hb_codepoint_t));

  /* Primary route: keep GPOS alive, let GSUB be droppable. This forces the
   * GPOS branch of _populate_gids_to_retain, driving GPOS Context/Coverage
   * closure (the GPOS twin of the reported GSUB overflow). drop_gpos is forced
   * false here regardless of the carved bit so we always traverse the GPOS
   * closure path on this call. */
  doSubset (face, text, text_len,
	    drop_hints,
	    /*drop_gsub=*/drop_gsub,
	    /*drop_gpos=*/false,
	    /*drop_gdef=*/drop_gdef,
	    retain_gids);

  /* Secondary route: fully fuzz-controlled drop selection, including the
   * GSUB+GPOS combinations, so mutations can explore the other branch
   * orderings (e.g. GPOS kept with GDEF variation-index collection, or GSUB
   * kept alongside) without re-running the exact same closure state. */
  doSubset (face, text, text_len,
	    drop_hints,
	    drop_gsub,
	    drop_gpos,
	    drop_gdef,
	    retain_gids);

  hb_face_destroy (face);
  hb_blob_destroy (blob);

  return 0;
}