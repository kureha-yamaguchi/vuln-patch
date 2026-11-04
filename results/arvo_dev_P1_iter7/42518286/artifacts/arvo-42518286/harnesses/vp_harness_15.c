#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/*
 * H6 route: build a pre-R13 Dwg_Data programmatically via the public
 * dwg_add_Document() entry point, then tear it down with dwg_free().
 *
 * This deliberately AVOIDS dwg_decode() and the raw pre-R13 byte parser
 * (decode_preR13_section_hdr), so it never reaches the unrelated
 * heap-buffer-overflow in that decoder stage. Instead it drives the
 * document-construction path -> dwg_free teardown, which is where the
 * aliased-handleref double-free (header_vars handles also living in
 * object_ref) can surface. dwg_add_Document / dwg_free are the real
 * public API; we only choose the version, metric flag and iteration
 * count from the fuzz bytes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Need at least a couple of control bytes. */
  if (size < 2)
    return 0;

  /* Carve the controlling fields from the fuzz input, giving libFuzzer
     the full range of each. */
  uint8_t sel      = data[0];
  uint8_t metric   = data[1];

  /* Choose a pre-R13 version (the branch selector that makes dwg_free
     take the dwg_free_preR13_header_vars path) plus a couple of
     neighbours so the fuzzer can also reach the R13+ teardown branch. */
  Dwg_Version_Type ver;
  switch (sel % 6)
    {
    case 0: ver = R_11;  break;  /* pre-R13 */
    case 1: ver = R_10;  break;  /* pre-R13 */
    case 2: ver = R_9;   break;  /* pre-R13 */
    case 3: ver = R_2_6; break;  /* pre-R13 */
    case 4: ver = R_13;  break;  /* R13+ branch (sibling teardown) */
    default: ver = R_14; break;  /* R13+ branch (sibling teardown) */
    }

  /* dwg_add_Document(version, imperial) : 2 args.
     Builds a fresh Dwg_Data whose object_ref table is populated via
     dwg_add_handleref / dwg_new_ref during construction. */
  Dwg_Data *dwg = dwg_add_Document (ver, (int)(metric & 1));
  if (!dwg)
    return 0;

  /* Exercise the ownership/teardown path. If any handleref inserted
     into dwg->object_ref aliases a header-variable handle, dwg_free
     will double-free it here -- the root-cause region, reached via a
     construction route that never touches the raw byte decoder. */
  dwg_free (dwg);

  /* dwg_add_Document returns a heap-allocated Dwg_Data; dwg_free frees
     the contents but not the container, so release the shell. */
  free (dwg);

  return 0;
}