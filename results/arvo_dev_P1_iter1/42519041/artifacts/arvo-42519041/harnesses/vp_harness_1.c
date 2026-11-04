/*****************************************************************************/
/*  LibreDWG sibling-bug harness: drive dwg_decode -> decode_R13_R2000 ->   */
/*  dwg_decode_header_variables -> bit_read_B along the R13-R2000 path.      */
/*                                                                           */
/*  Root cause under study: bit_read_B (and its RC/RL/BB/BT/... siblings)    */
/*  read dat->chain[dat->byte] after advancing dat->byte/dat->bit past the   */
/*  end of the buffer. The header-variables spec walks many such primitive   */
/*  reads without re-validating remaining length, so an undersized / lying   */
/*  section layout lets the bit cursor run off the chain => heap-buffer      */
/*  overflow READ. Any path that reaches these primitives with an            */
/*  over-advanced cursor is a sibling.                                       */
/*****************************************************************************/

/* Keep this include block VERBATIM and FIRST (compat-header shadowing). */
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

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* The reference harness only calls dwg_decode when the input looks like a
     DWG ("AC..."). To keep the recorded PoC a valid seed we preserve that
     exact bytes->API mapping: feed (data,size) directly as the Bit_Chain,
     no length prefix, no re-encoding. dwg_decode dispatches R_13..R_2000 to
     decode_R13_R2000, which includes header.spec / header_variables.spec and
     drives bit_read_B & friends. */

  if (size < 2)
    return 0;

  /* Only the DWG path reaches the crash region; match the reference gate. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data; /* same as reference: no copy, no NUL */
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* ANCHOR: this is exactly the call the reference harness makes, and the
     one the PoC was shaped for. It walks dwg_decode -> decode_R13_R2000 ->
     dwg_decode_header_variables -> bit_read_B. */
  int error = dwg_decode (&dat, &dwg);

  /* EXPLORE around the anchor: even after a non-critical decode, re-drive
     the parsed state through sibling public entry points that re-read the
     same bit-cursor-based primitives, to exercise the root cause along
     additional call paths the reference harness never touches. */
  if (error < DWG_ERR_CRITICAL)
    {
      /* dwg_bmp walks the header/thumbnail layout using the same Bit_Chain
         accessors; a lying header can push its cursor out of bounds too. */
      BITCODE_RL bmpsize = 0;
      (void)dwg_bmp (&dwg, &bmpsize);

      /* resolve_objectrefs walks object refs produced during decode; a
         sibling path into the same under-validated structures. */
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);

  /* EXPLORE 2: re-entrant decode of the same bytes into a fresh Dwg_Data.
     Idempotence of decode is expected for any correct implementation: a
     second decode of identical bytes must not behave differently w.r.t.
     buffer safety. This re-walks the full primitive-read chain again,
     giving the fuzzer a second shot at the overflow with mutated inputs. */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = (unsigned char *)data;
    dat2.size = size;
    dat2.byte = 0;
    dat2.bit = 0;
    (void)dwg_decode (&dat2, &dwg2);
    dwg_free (&dwg2);
  }

  return 0;
}