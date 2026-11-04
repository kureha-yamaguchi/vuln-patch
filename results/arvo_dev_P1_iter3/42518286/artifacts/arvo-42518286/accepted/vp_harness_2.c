#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * H2 sibling probe: dwg_free_header_vars (R13+ header-var free path).
 *
 * Anchor: the recorded PoC begins "AC1010 ...." (pre-R13). The reference
 * harness feeds the raw (data,size) buffer directly to dwg_decode and then
 * dwg_free. We preserve that exact byte-to-API mapping for the main run so
 * the seed still reaches the free logic.
 *
 * Exploration: dwg_free selects dwg_free_preR13_header_vars when
 * dwg->header.version < R_13, otherwise dwg_free_header_vars. The version is
 * derived from the first 6 bytes ("AC10xx" magic). To steer the free routine
 * into the R13+ branch (H2) without destroying the PoC's validity as a DWG
 * stream, we make a second, independently-versioned copy of the buffer in
 * which the magic has been bumped to an R13+ code (AC1012/AC1014/AC1015/...).
 * The fuzzer's mutations of the remaining payload then exercise the aliasing
 * of handle-refs between header vars and dwg->object_ref[] along the R13+
 * free path. We leave the version code range open so libFuzzer can walk
 * across every supported version banner.
 */

/* Known DWG magic banners, R13 and later (>= R_13), so dwg_free takes the
   dwg_free_header_vars branch. */
static const char *const r13plus_magics[] = {
  "AC1012", /* R13 */
  "AC1014", /* R14 */
  "AC1015", /* R2000 */
  "AC1018", /* R2004 */
  "AC1021", /* R2007 */
  "AC1024", /* R2010 */
  "AC1027", /* R2013 */
  "AC1032", /* R2018 */
};

static void run_decode(const unsigned char *buf, size_t n)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = n;

  if (n > 2 && buf[0] == 'A' && buf[1] == 'C')
    {
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          /* Still exercises the free path with whatever partial state was
             built, which is exactly where the double-free lives. */
          dwg_free (&dwg);
          return;
        }
    }
  else
    {
      /* Not a DWG magic; nothing for this harness to do. */
      return;
    }

  /* Drive the region of interest: dwg_free -> dwg_free_header_vars /
     dwg_free_preR13_header_vars plus the global object_ref[] free loop. */
  dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Need at least the 6-byte version banner to form a DWG stream. */
  if (size < 6)
    return 0;

  /* --- Anchor: exact byte-to-API mapping of the reference harness. --- */
  run_decode ((const unsigned char *)data, size);

  /* --- Exploration (H2): same bytes, R13+ version banner. ---
     Copy the fuzz buffer and overwrite only the 6-byte magic with an R13+
     banner so dwg_free selects dwg_free_header_vars. We pick which banner
     from a byte the fuzzer controls, giving it the whole range of R13+
     versions without clamping to one safe value. */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        size_t nmagic = sizeof (r13plus_magics) / sizeof (r13plus_magics[0]);
        /* selector byte: use last byte of input (payload-controlled). */
        size_t sel = (size_t)data[size - 1] % nmagic;
        const char *magic = r13plus_magics[sel];

        memcpy (copy, data, size);
        memcpy (copy, magic, 6);

        run_decode (copy, size);
        free (copy);
      }
  }

  return 0;
}