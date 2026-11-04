/*****************************************************************************/
/*  LibreDWG fuzz harness — sibling-bug probe H2: dwg_free_header_vars       */
/*                                                                           */
/*  Drives the public decode API on an R13+ (AC1012/AC1014/AC1015) buffer    */
/*  so that dwg_free takes the post-R13 branch                               */
/*      dwg->header.version >= R_13 -> dwg_free_header_vars (dwg)            */
/*  instead of the pre-R13 branch the recorded PoC hits. Same root cause:    */
/*  header-variable handlerefs that also live in dwg->object_ref are freed   */
/*  twice. The fuzzer owns the header-variable handle fields via the raw     */
/*  payload bytes.                                                           */
/*****************************************************************************/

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

/*
 * We keep the reference harness's bytes-to-API mapping intact: the fuzz
 * bytes are handed to dwg_decode via a Bit_Chain whose chain pointer is the
 * raw buffer. The ONLY thing we do differently is force the version magic so
 * that execution lands inside the R13..R2000 dialect (so dwg_free goes down
 * the dwg_free_header_vars branch rather than dwg_free_preR13_header_vars).
 *
 * The magic is spliced in by the harness; everything after the 6-byte magic
 * comes straight from the fuzzer, so the mutator owns the section locator /
 * header / header-variable handle fields that populate object_ref and
 * header_vars.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least something past the magic to be worth decoding. */
    if (size < 8)
        return 0;

    /* Pick one of the R13..R2000 magics from the first fuzz byte so the
       fuzzer can explore AC1012 / AC1014 / AC1015, but never pre-R13. */
    static const char *const magics[] = { "AC1012", "AC1014", "AC1015" };
    const char *magic = magics[data[0] % 3];

    /* Build the variant container in the harness:
       6-byte version magic + the fuzzer's remaining bytes as the rest of the
       file (section locator, header section, header-variable handle fields).
       We terminate with a NUL so string-ish readers inside the decoder don't
       run off the end spuriously (decode itself works on the length-bounded
       Bit_Chain). */
    size_t payload = size - 1;           /* drop the magic-selector byte */
    size_t total = 6 + payload;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;

    memcpy(buf, magic, 6);
    memcpy(buf + 6, data + 1, payload);
    buf[total] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));

    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    /* Public decode entry point, exactly as the reference harness calls it
       for DWG input (chain[0]=='A' && chain[1]=='C'). */
    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        /* Still exercise the free path on the partially-built structure:
           that is where the aliased object_ref double-free lives. */
        dwg_free(&dwg);
        free(buf);
        return 0;
      }

    /* Primary target: drive the decoded (R13+) structure into dwg_free so the
       dwg_free_header_vars branch runs against an object_ref table that may
       alias header-variable handlerefs. */
    dwg_free(&dwg);

    free(buf);
    return 0;
}