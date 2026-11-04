#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Root cause: preR13 free path double-frees a handleref that was shared
 * between header_vars and the global object_ref table (dwg_new_ref /
 * dwg_add_handleref produce duplicate pointers freed twice in dwg_free).
 *
 * New route: instead of the reference harness's generic decode->output->free,
 * we decode the same PoC bytes, then drive the decoded Dwg_Data through
 * dwg_encode() which rebuilds the handle/reference tables, then free the
 * re-encoded output's chain and the dwg. The encode pass re-walks the same
 * object/ref machinery (dwg_obj_is_control, dwg_free_object via the control
 * objects, header-vars) from a mutated state, opening a different entry into
 * the touched free region than the reference harness.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };

  if (size < 3)
    return 0;

  /* Keep the reference harness's bytes-to-API mapping: DWG detection. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *) data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: decode the same bytes the recorded PoC drives. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* New route: re-encode the decoded model. dwg_encode rebuilds the handle
   * reference tables, re-walking the same object_ref / control-object
   * machinery that produced the duplicated handleref pointers at the root
   * of the crash. This reaches dwg_obj_is_control / dwg_free_object from a
   * different state than the generic output path. */
  memset (&out_dat, 0, sizeof (out_dat));
  bit_chain_set_version (&out_dat, &dat);
  out_dat.version = dwg.header.version;
  out_dat.from_version = dwg.header.from_version;

  /* dwg_encode may allocate out_dat.chain; guard failures so we don't
   * report sanitizer-false-positives on inputs the encoder legitimately
   * rejects. */
  (void) dwg_encode (&dwg, &out_dat);

  if (out_dat.chain)
    {
      bit_chain_free (&out_dat);
    }

  /* Free the decoded model: this is the anchored crash site (dwg_free ->
   * preR13 header-vars + object_ref free). Reaching it after an encode pass
   * exercises whether the fix hardened the shared-handleref free regardless
   * of the intervening re-encode. */
  dwg_free (&dwg);

  return 0;
}